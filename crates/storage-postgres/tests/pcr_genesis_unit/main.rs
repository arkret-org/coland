use coland_storage_postgres::test_fixtures::{
    device_authorization_history as device_history_fixture, sql_fault_matrix,
};
use coland_test_support::historical_control_source;
#[path = "../support/mod.rs"]
mod support;

mod principal_resolution_update;

use arkret_models_crypto::BackupActiveSeriesPointer;
use arkret_models_identity::{
    IdentityBindingPurpose, IdentityCreationControlProofKind, PCR_GENESIS_UNIT_KINDS,
    UnsignedIdentityCreationControlProof, UnsignedIdentityCreationControlProofBody,
};
use arkret_models_kernel::events_payloads::device_identity::{
    DeviceAuthorizePayload, device_authorize_payload_digest,
};
use arkret_models_kernel::principal_operations::PcrGenesisAdmissionInput;
use arkret_wire::{
    BackupId, BackupSeriesId, DetachedSignatureContext, DeviceId, DidCoreId, DidUrl, EventKind,
    Hash, IdempotencyKey, PcrGenesisUnit, RealmId, StreamCommitAuthorityRef, StreamCommitId,
    TransactionId, WebOrigin,
};
use coland_storage::authority_ports::*;
use coland_storage::{
    AcceptedDeviceAuthorizationOutcome, AuthorityCommitTransaction, ConflictCode,
    CurrentRealmAuthority, DeviceRevocationStore, KeyBackupListPosition, KeyBackupListQuery,
    KeyBackupStore, PcrGenesisCommitOutcome, PcrGenesisCommitUnit, PersistenceError,
    SecurityTransactionStore,
};
use coland_storage_postgres::{
    Db, PgAuthorityCommitStore, PgDeviceRevocationStore, PgKeyBackupStore, PgPool,
    PgSecurityTransactionStore,
};
use device_history_fixture::{DeviceHistoryFixture, DeviceHistoryFixtureOptions};
use diesel::sql_types::{BigInt, Jsonb, Text, Uuid};
use diesel_async::RunQueryDsl;
use ed25519_dalek::{Signer, SigningKey};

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

async fn device_list_position(
    pool: &PgPool,
    recipient: &arkret_wire::AccountId,
    owner: &arkret_wire::AccountId,
) -> i64 {
    let recipient = arkret_wire::ActorId::account(recipient.clone())
        .canonical_key()
        .unwrap();
    let owner = arkret_wire::ActorId::account(owner.clone())
        .canonical_key()
        .unwrap();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT COALESCE(MAX(channel_position),0) AS count FROM account_global_versions WHERE actor_key=$1 AND channel='device_lists' AND item_key=$2")
        .bind::<Text,_>(recipient).bind::<Text,_>(owner)
        .get_result::<CountRow>(&mut conn).await.unwrap().count
}

#[derive(diesel::QueryableByName)]
struct DeviceCurrentRow {
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = Jsonb)]
    value: serde_json::Value,
}

/// Every durable row a PCR genesis admission can write for one Realm and its
/// principal.
#[derive(Debug, PartialEq, Eq, diesel::QueryableByName)]
struct GenesisFootprint {
    #[diesel(sql_type = BigInt)]
    genesis_units: i64,
    #[diesel(sql_type = BigInt)]
    account_slots: i64,
    #[diesel(sql_type = BigInt)]
    realm_authorities: i64,
    #[diesel(sql_type = BigInt)]
    canonical_events: i64,
    #[diesel(sql_type = BigInt)]
    stream_commits: i64,
    #[diesel(sql_type = BigInt)]
    authority_roots: i64,
    #[diesel(sql_type = BigInt)]
    principal_resolutions: i64,
    #[diesel(sql_type = BigInt)]
    devices: i64,
    #[diesel(sql_type = BigInt)]
    device_generations: i64,
    #[diesel(sql_type = BigInt)]
    device_authorizations: i64,
}

const NO_FOOTPRINT: GenesisFootprint = GenesisFootprint {
    genesis_units: 0,
    account_slots: 0,
    realm_authorities: 0,
    canonical_events: 0,
    stream_commits: 0,
    authority_roots: 0,
    principal_resolutions: 0,
    devices: 0,
    device_generations: 0,
    device_authorizations: 0,
};

const ACCEPTED_FOOTPRINT: GenesisFootprint = GenesisFootprint {
    genesis_units: 1,
    account_slots: 1,
    realm_authorities: 1,
    canonical_events: 3,
    stream_commits: 3,
    authority_roots: 1,
    principal_resolutions: 1,
    devices: 1,
    device_generations: 1,
    device_authorizations: 1,
};

async fn footprint(
    pool: &PgPool,
    realm_id: &RealmId,
    principal_id: &DidCoreId,
) -> GenesisFootprint {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT \
           (SELECT COUNT(*) FROM pcr_genesis_units WHERE realm_id=$1) AS genesis_units, \
           (SELECT COUNT(*) FROM identity_anchor_account_slots WHERE realm_id=$1) AS account_slots, \
           (SELECT COUNT(*) FROM realm_authorities WHERE realm_id=$1) AS realm_authorities, \
           (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1) AS canonical_events, \
           (SELECT COUNT(*) FROM stream_commits WHERE realm_id=$1) AS stream_commits, \
           (SELECT COUNT(*) FROM realm_authority_root_current_states WHERE realm_id=$1) \
             AS authority_roots, \
           (SELECT COUNT(*) FROM principal_resolutions WHERE principal_id=$2) \
             AS principal_resolutions, \
           (SELECT COUNT(*) FROM devices WHERE actor_id=$2) AS devices, \
           (SELECT COUNT(*) FROM pcr_device_generation_current_states WHERE realm_id=$1) \
             AS device_generations, \
           (SELECT COUNT(*) FROM pcr_device_authorization_current_states WHERE realm_id=$1) \
             AS device_authorizations",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(principal_id.as_str())
    .get_result::<GenesisFootprint>(&mut *conn)
    .await
    .unwrap()
}

async fn unit_footprint(pool: &PgPool, unit: &PcrGenesisCommitUnit) -> GenesisFootprint {
    footprint(
        pool,
        &unit.submission.pcr_realm_id,
        &unit.submission.principal_id,
    )
    .await
}

/// Contract database pool and the singleton Station every fixture commits for.
async fn contract_store() -> (PgPool, DidCoreId) {
    let url = support::contract_database_url();
    support::ensure_contract_database(&url).await;
    let pool = Db::connect(&url, Default::default()).await.unwrap().pool;
    let station = contract_station(&pool).await;
    (pool, station)
}

async fn contract_station(pool: &PgPool) -> DidCoreId {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "INSERT INTO device_inventory_station(singleton,station_id) \
         VALUES(TRUE,'ak:did_core:web:pcr-contract.example') ON CONFLICT(singleton) DO NOTHING",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let station =
        diesel::sql_query("SELECT station_id FROM device_inventory_station WHERE singleton")
            .get_result::<StationRow>(&mut *conn)
            .await
            .unwrap();
    drop(conn);
    DidCoreId::new(station.station_id).unwrap()
}

// Device-list projections require an active account before the first PCR write.
async fn register_rotation_account(pool: &PgPool, account: &arkret_wire::AccountId) {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO accounts(principal_id,station_id) VALUES ($1,$2)")
        .bind::<Text, _>(account.principal_id.as_str())
        .bind::<Text, _>(account.station_id.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
}

fn hash(value: &str) -> Hash {
    Hash::new(arkret_canonical::sha256_digest(value.as_bytes())).unwrap()
}

fn fixture(station: &DidCoreId) -> DeviceHistoryFixture {
    let options = DeviceHistoryFixtureOptions {
        local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
        ..Default::default()
    };
    DeviceHistoryFixture::new_with(device_history_fixture::did_web_station(station), options)
}

/// Rotation creation has a live approval and a bounded TTL; give its Events a
/// recent, deterministic-within-the-test authority cut.
fn rotation_fixture(station: &DidCoreId) -> DeviceHistoryFixture {
    let at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_mins(10),
    );
    DeviceHistoryFixture::new_with(
        device_history_fixture::did_web_station(station),
        DeviceHistoryFixtureOptions {
            local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
            founding_not_before: at,
            created_at: at,
            ..Default::default()
        },
    )
}

fn unit(station: DidCoreId) -> PcrGenesisCommitUnit {
    let fixture = fixture(&station);
    assemble(station, fixture)
}

/// Re-author the genesis unit around a founding authorize payload that
/// claims `generation`.
///
/// Recompute the root-committed descriptor
/// digest, all three producer proofs, the derived PCR id and the commit chain are
/// all recomputed; the only defect left is the claimed generation.
fn reauthor_founding_generation(fixture: &mut DeviceHistoryFixture, generation: u64) {
    let payload = &fixture.events[1].payload;
    let mut payload = payload.clone();
    payload.insert(
        "authorized_device_generation".to_owned(),
        serde_json::json!(generation),
    );
    let payload = serde_json::Value::Object(payload.into_iter().collect());
    let digest =
        device_authorize_payload_digest(&payload, arkret_canonical::DigestSuite::Sha256).unwrap();

    let mut create = fixture.events[0].clone();
    let descriptor = create
        .payload
        .get_mut("object")
        .and_then(|object| object.get_mut("founding_device_descriptor"))
        .and_then(serde_json::Value::as_object_mut)
        .expect("a PCR create carries its founding device descriptor");
    assert!(descriptor.contains_key("founding_authorize_payload_digest"));
    descriptor.insert(
        "founding_authorize_payload_digest".to_owned(),
        serde_json::to_value(digest).unwrap(),
    );
    let root_seed = DeviceHistoryFixtureOptions::default().root_seed;
    let root = arkret_canonical::ed25519_pubkey_to_did_key_multibase(
        &SigningKey::from_bytes(&root_seed)
            .verifying_key()
            .to_bytes(),
    );
    let create = device_history_fixture::sign_event(
        create,
        DidUrl::new(format!("did:key:{root}#{root}")).unwrap(),
        root_seed,
    );
    let authorize = fixture.raw_event(
        EventKind::DeviceAuthorize,
        payload,
        &create.require_realm_id().expect("Realm event"),
    );
    let authorize = device_history_fixture::sign_event(
        authorize,
        fixture.device_verification_method.clone(),
        fixture.founding_device_signing_seed,
    );
    fixture.events.clear();
    fixture.commits.clear();
    fixture.append(vec![create, authorize]);
    let policy=fixture.event(EventKind::PolicySet,serde_json::json!({"policy_id":fixture.initial_policy.policy_id,"value":fixture.initial_policy}));
    fixture.append(vec![policy]);
}

/// Relay the fixture's genesis unit and its commits as the complete unit the
/// governance Station admits.
fn assemble(station: DidCoreId, fixture: DeviceHistoryFixture) -> PcrGenesisCommitUnit {
    let created_at = fixture.commits[0].committed_at;
    let evidence = arkret_signatures::webvh::sign_registration_did_evidence_draft(
        &fixture.inception,
        created_at,
        &[70; 32],
    )
    .unwrap()
    .accept(created_at)
    .unwrap();
    let create = fixture.events[0].clone();
    let authorize = fixture.events[1].clone();
    let authorize_value =
        serde_json::Value::Object(authorize.payload.clone().into_iter().collect());
    let create_digest =
        Hash::new(arkret_canonical::canonical_sha256(&create.payload).unwrap()).unwrap();
    let authorize_digest =
        device_authorize_payload_digest(&authorize_value, arkret_canonical::DigestSuite::Sha256)
            .unwrap();
    let initial_session = coland_test_support::pcr_genesis::fixture_initial_session(
        &station,
        &fixture.founding_device_id,
    );
    let registration_request_digest = hash(create.event_id.as_str());
    let proof = arkret_signatures::webvh::sign_identity_creation_control_proof(
        UnsignedIdentityCreationControlProof::new(UnsignedIdentityCreationControlProofBody {
            proof_kind: IdentityCreationControlProofKind::DidWebvhInceptionUpdateKey,
            purpose: IdentityBindingPurpose::AccountBindingAndPcrGenesis,
            account_subject: hash(fixture.account.principal_id.as_str()),
            principal_id: fixture.account.principal_id.clone(),
            did: fixture.did.clone(),
            registration_anchor_digest: fixture.registration_anchor.canonical_digest().unwrap(),
            did_version_id: evidence.version_id.clone(),
            control_key_digest: evidence.control_key_digest.clone(),
            pcr_realm_id: create.require_realm_id().expect("Realm event").clone(),
            realm_create_payload_digest: create_digest,
            founding_authorize_payload_digest: authorize_digest,
            initial_session_request_digest: initial_session.canonical_request_digest().unwrap(),
            genesis_unit_kinds: PCR_GENESIS_UNIT_KINDS,
            identity_creation_lease_handle: "fixture-lease".to_owned(),
            lease_fence: 1,
            dpop_jkt: initial_session
                .session_public_key
                .thumbprint_sha256()
                .unwrap(),
            audience_id: station.clone(),
            origin: WebOrigin::new("https://principal.example").unwrap(),
            trust_domain: fixture.initial_policy.trust_domain.clone(),
            verification_key_multibase: arkret_canonical::ed25519_pubkey_to_did_key_multibase(
                &ed25519_dalek::SigningKey::from_bytes(&[70; 32])
                    .verifying_key()
                    .to_bytes(),
            ),
            signature_algorithm: arkret_wire::DetachedSignatureAlgorithm::Ed25519,
        })
        .unwrap(),
        &[70; 32],
    )
    .unwrap();
    let submission = PcrGenesisAdmissionInput {
        account_authority_id: station.clone(),
        principal_id: fixture.account.principal_id.clone(),
        did: fixture.did.clone(),
        pcr_realm_id: create.require_realm_id().expect("Realm event").clone(),
        did_version_id: evidence.version_id.clone(),
        control_key_digest: evidence.control_key_digest.clone(),
        idempotency_key: IdempotencyKey::new(format!("pcr-genesis:{registration_request_digest}"))
            .unwrap(),
        registration_request_digest,
        account_subject: proof.account_subject.clone(),
        identity_creation_lease_handle: proof.identity_creation_lease_handle.clone(),
        lease_fence: proof.lease_fence,
        initial_session,
        principal_registration_anchor: fixture.registration_anchor,
        registration_did_evidence: evidence,
        identity_creation_control_proof: proof,
        genesis_unit: PcrGenesisUnit {
            events: [create.clone(), authorize.clone(), fixture.events[2].clone()],
        },
    };
    let authority = CurrentRealmAuthority {
        realm_id: create.require_realm_id().expect("Realm event").clone(),
        generation: 0,
        service_id: station,
        authority_ref: StreamCommitAuthorityRef::GenesisOrChangeEvent(create.event_id.clone()),
        last_handoff_ref: None,
    };
    let transactions = [
        (create, fixture.commits[0].clone()),
        (authorize, fixture.commits[1].clone()),
        (fixture.events[2].clone(), fixture.commits[2].clone()),
    ]
    .map(|(event, commit)| AuthorityCommitTransaction {
        expected_authority: authority.clone(),
        event,
        commit,
        producer_signer_fact: None,
        mls_state: None,
        welcomes: Vec::new(),
        recipient_queue_capacity: 0,
    });
    let exact_request_body = serde_json::to_vec(&submission).unwrap();
    PcrGenesisCommitUnit {
        submission,
        exact_request_body,
        transactions,
    }
}

#[tokio::test]
async fn founding_device_conflict_rolls_back_all_commits_and_exact_replay_is_stable() {
    let url = support::contract_database_url();
    support::ensure_contract_database(&url).await;
    let pool = Db::connect(&url, Default::default()).await.unwrap().pool;
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "INSERT INTO device_inventory_station(singleton,station_id) \
         VALUES(TRUE,'ak:did_core:web:pcr-contract.example') ON CONFLICT(singleton) DO NOTHING",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let station =
        diesel::sql_query("SELECT station_id FROM device_inventory_station WHERE singleton")
            .get_result::<StationRow>(&mut *conn)
            .await
            .unwrap();
    let unit = unit(DidCoreId::new(station.station_id.clone()).unwrap());
    unit.validate().unwrap();
    let device_id = serde_json::from_value::<
        arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload,
    >(serde_json::Value::Object(
        unit.submission
            .genesis_unit
            .founding_authorize()
            .payload
            .clone()
            .into_iter()
            .collect(),
    ))
    .unwrap()
    .device_id;
    let principal = unit.submission.principal_id.as_str();
    diesel::sql_query(
        "INSERT INTO devices(id,station_id,actor_id,device_id,payload) VALUES($1,$2,$3,$4,'{}'::jsonb)",
    )
    .bind::<Uuid, _>(uuid::Uuid::now_v7())
    .bind::<Text, _>(&station.station_id)
    .bind::<Text, _>(principal)
    .bind::<Text, _>(device_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);

    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let at = unit.transactions[0].commit.committed_at;
    assert!(
        store
            .pcr_genesis_replay(&unit.submission, &unit.exact_request_body)
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.admit_pcr_genesis_unit(&unit, at).await.is_err());
    assert!(
        store
            .current_authority(&unit.submission.pcr_realm_id)
            .await
            .unwrap()
            .is_none()
    );
    for transaction in &unit.transactions {
        assert!(
            store
                .queued_event(&transaction.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
    }
    let mut conn = pool.get().await.unwrap();
    let remaining =
        diesel::sql_query("SELECT COUNT(*) AS count FROM pcr_genesis_units WHERE realm_id=$1")
            .bind::<Text, _>(unit.submission.pcr_realm_id.as_str())
            .get_result::<CountRow>(&mut *conn)
            .await
            .unwrap();
    assert_eq!(remaining.count, 0);
    let resolution = diesel::sql_query(
        "SELECT COUNT(*) AS count FROM principal_resolutions WHERE principal_id=$1 AND station_id=$2",
    )
    .bind::<Text, _>(principal)
    .bind::<Text, _>(&station.station_id)
    .get_result::<CountRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(resolution.count, 0);
    let realm_root = diesel::sql_query(
        "SELECT COUNT(*) AS count FROM realm_authority_root_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(unit.submission.pcr_realm_id.as_str())
    .get_result::<CountRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(realm_root.count, 0);
    diesel::sql_query("DELETE FROM devices WHERE actor_id=$1 AND device_id=$2")
        .bind::<Text, _>(principal)
        .bind::<Text, _>(device_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);

    let committed = store.admit_pcr_genesis_unit(&unit, at).await.unwrap();
    let PcrGenesisCommitOutcome::Committed(result) = committed else {
        panic!("first PCR genesis must commit");
    };
    let mut conn = pool.get().await.unwrap();
    let anchor = diesel::sql_query(
        "SELECT COUNT(*) AS count FROM identity_anchor_account_slots \
         WHERE realm_id=$1 AND create_event_id=$2 AND account_authority_id=$3 \
         AND account_subject=$4 AND principal_id=$5 AND station_id=$6",
    )
    .bind::<Text, _>(unit.submission.pcr_realm_id.as_str())
    .bind::<Text, _>(unit.submission.genesis_unit.create().event_id.as_str())
    .bind::<Text, _>(unit.submission.account_authority_id.as_str())
    .bind::<Text, _>(unit.submission.account_subject.as_str())
    .bind::<Text, _>(unit.submission.principal_id.as_str())
    .bind::<Text, _>(station.station_id.as_str())
    .get_result::<CountRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(anchor.count, 1);
    let generation = diesel::sql_query(
        "SELECT current_commit_id,value FROM pcr_device_generation_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(unit.submission.pcr_realm_id.as_str())
    .get_result::<DeviceCurrentRow>(&mut *conn)
    .await
    .unwrap();
    let authorization = diesel::sql_query(
        "SELECT current_commit_id,value FROM pcr_device_authorization_current_states \
         WHERE realm_id=$1 AND device_id=$2",
    )
    .bind::<Text, _>(unit.submission.pcr_realm_id.as_str())
    .bind::<Text, _>(device_id.as_str())
    .get_result::<DeviceCurrentRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(
        generation.current_commit_id,
        result.commits[1].commit_id.as_str()
    );
    assert_eq!(
        authorization.current_commit_id,
        result.commits[1].commit_id.as_str()
    );
    assert_eq!(
        generation.value,
        serde_json::json!({"current_device_generation":1})
    );
    assert_eq!(authorization.value["authorized_device_generation"], 1);
    assert_eq!(
        authorization.value["device_authorize_event_id"],
        serde_json::json!(unit.transactions[1].event.event_id)
    );
    assert!(authorization.value.get("device_id").is_none());
    drop(conn);
    assert_eq!(
        store
            .pcr_genesis_replay(&unit.submission, &unit.exact_request_body)
            .await
            .unwrap(),
        Some(result.clone()),
    );
    assert_eq!(
        store.admit_pcr_genesis_unit(&unit, at).await.unwrap(),
        PcrGenesisCommitOutcome::Duplicate(result),
    );
    let mut changed = unit;
    changed.exact_request_body.push(b' ');
    assert!(
        store
            .pcr_genesis_replay(&changed.submission, &changed.exact_request_body)
            .await
            .is_err()
    );
    assert!(store.admit_pcr_genesis_unit(&changed, at).await.is_err());
}

fn is_duplicate_conflict<T>(outcome: &Result<T, PersistenceError>) -> bool {
    matches!(outcome, Err(PersistenceError::Conflict(code)) if code == "duplicate_conflict")
}

#[tokio::test]
async fn every_pcr_genesis_write_rolls_back_and_restart_preserves_the_first_outcome() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let station = contract_station(&pool).await;
    let unit = unit(station);
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let at = unit.transactions[0].commit.committed_at;
    let accepted = sql_fault_matrix::exhaust_writes(&pool, "pcr_genesis", || {
        store.admit_pcr_genesis_unit(&unit, at)
    })
    .await;
    let PcrGenesisCommitOutcome::Committed(result) = accepted else {
        panic!("fresh PCR unit");
    };
    result.validate_against(&unit.submission).unwrap();
    assert_eq!(unit_footprint(&pool, &unit).await, ACCEPTED_FOOTPRINT);
    let before = sql_fault_matrix::snapshot(&pool).await;
    let restarted = Db::connect(database.url(), Default::default())
        .await
        .unwrap();
    let reopened = PgAuthorityCommitStore {
        pool: restarted.pool,
    };
    assert_eq!(
        reopened.admit_pcr_genesis_unit(&unit, at).await.unwrap(),
        PcrGenesisCommitOutcome::Duplicate(result.clone())
    );
    assert_eq!(
        reopened
            .pcr_genesis_replay(&unit.submission, &unit.exact_request_body)
            .await
            .unwrap(),
        Some(result)
    );
    let mut different = unit.clone();
    different.exact_request_body.push(b' ');
    assert!(is_duplicate_conflict(
        &reopened.admit_pcr_genesis_unit(&different, at).await
    ));
    assert_eq!(sql_fault_matrix::snapshot(&pool).await, before);
}

fn unrelated_commit_id() -> StreamCommitId {
    StreamCommitId::from_digest(arkret_canonical::sha256_bytes(b"unrelated-commit"))
}

/// A genesis unit whose Commits do not form the exact ordered chain over its
/// three Events (`authority-commit-log.md` section 3) is rejected before any
/// durable write.
#[tokio::test]
async fn misbound_genesis_commit_chain_is_rejected_with_no_durable_write() {
    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    type GenesisMutation = fn(&mut PcrGenesisCommitUnit);
    let cases: [(&str, GenesisMutation); 7] = [
        (
            "authorize commit does not chain to the create commit",
            |unit| {
                unit.transactions[1].commit.previous_commit_ref = Some(unrelated_commit_id());
            },
        ),
        ("authorize commit omits its predecessor", |unit| {
            unit.transactions[1].commit.previous_commit_ref = None;
        }),
        ("create commit claims a predecessor", |unit| {
            unit.transactions[0].commit.previous_commit_ref = Some(unrelated_commit_id());
        }),
        ("authorize commit skips a stream position", |unit| {
            unit.transactions[1].commit.stream_position = 2;
        }),
        ("create commit is not at stream position zero", |unit| {
            unit.transactions[0].commit.stream_position = 1;
            unit.transactions[1].commit.stream_position = 2;
        }),
        ("authorize commit orders the create Event", |unit| {
            unit.transactions[1].commit.event_ref = unit.transactions[0].event.event_id.clone();
        }),
        (
            "authorize commit claims a later governance generation",
            |unit| {
                unit.transactions[1].commit.governance_generation = 1;
            },
        ),
    ];
    for (case, corrupt) in cases {
        let mut unit = unit(station.clone());
        unit.validate().unwrap();
        corrupt(&mut unit);
        assert!(unit.validate().is_err(), "{case}: storage validation");
        let at = unit.transactions[0].commit.committed_at;
        let rejected = store.admit_pcr_genesis_unit(&unit, at).await;
        assert!(
            matches!(rejected, Err(PersistenceError::SchemaViolation(_))),
            "{case}: {rejected:?}"
        );
        assert_eq!(unit_footprint(&pool, &unit).await, NO_FOOTPRINT, "{case}");
        assert_eq!(
            store
                .pcr_genesis_replay(&unit.submission, &unit.exact_request_body)
                .await
                .unwrap(),
            None,
            "{case}: a rejected unit leaves no receipt"
        );
    }
}

/// A valid signed registration cannot be relayed as another full Account.
#[tokio::test]
async fn human_genesis_relay_cannot_replace_its_account_station_or_principal() {
    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    for change_station in [true, false] {
        let original = unit(station.clone());
        original.validate().unwrap();
        let mut request = original.clone();
        if change_station {
            request.submission.account_authority_id =
                DidCoreId::new("ak:did_core:web:foreign.example").unwrap();
            // Keep the session internally consistent to exercise the signed Account check.
            request.submission.initial_session.audience_id =
                request.submission.account_authority_id.clone();
        } else {
            request.submission.principal_id =
                DidCoreId::new("ak:did_core:web:other-principal.example").unwrap();
        }
        request.exact_request_body =
            arkret_canonical::canonical_json_bytes(&request.submission).unwrap();
        assert!(
            request
                .submission
                .validate()
                .unwrap_err()
                .to_string()
                .contains("Human genesis account differs")
        );
        let refused = store
            .admit_pcr_genesis_unit(&request, request.transactions[0].commit.committed_at)
            .await;
        assert!(
            matches!(refused, Err(PersistenceError::SchemaViolation(_))),
            "{refused:?}"
        );
        assert_eq!(unit_footprint(&pool, &original).await, NO_FOOTPRINT);
        assert_eq!(unit_footprint(&pool, &request).await, NO_FOOTPRINT);
        assert!(
            store
                .pcr_genesis_replay(&request.submission, &request.exact_request_body)
                .await
                .unwrap()
                .is_none()
        );
    }
}

/// `device-lifecycle.md` section 5: a `registration_anchor` authorize MUST
/// carry `authorized_device_generation = 1`, the value the genesis unit
/// initializes. A fully re-signed unit claiming any other generation is
/// rejected with no durable write.
#[tokio::test]
async fn founding_authorize_generation_other_than_one_is_rejected_with_no_durable_write() {
    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };

    let mut registered = fixture(&station);
    let original = registered.events.clone();
    reauthor_founding_generation(&mut registered, 1);
    assert_eq!(
        registered.events, original,
        "re-authoring at the registered generation reproduces the exact unit"
    );
    assemble(station.clone(), registered).validate().unwrap();

    for generation in [2, 7] {
        let mut claimed = fixture(&station);
        reauthor_founding_generation(&mut claimed, generation);
        let unit = assemble(station.clone(), claimed);
        let reason = unit.validate().unwrap_err().to_string();
        assert!(
            reason.contains("device_authorize_endpoint_authority_mismatch"),
            "generation {generation}: {reason}"
        );
        let at = unit.transactions[0].commit.committed_at;
        let rejected = store.admit_pcr_genesis_unit(&unit, at).await;
        assert!(
            matches!(
                &rejected,
                Err(PersistenceError::SchemaViolation(reason))
                    if reason.contains("device_authorize_endpoint_authority_mismatch")
            ),
            "generation {generation}: {rejected:?}"
        );
        assert_eq!(
            unit_footprint(&pool, &unit).await,
            NO_FOOTPRINT,
            "generation {generation}"
        );
    }
}

/// `account-lifecycle.md` section 2.1.2: the same idempotency key with
/// different bytes yields `duplicate_conflict`. A different key targeting
/// the same PCR yields `pcr_genesis_conflict`. Neither conflict writes state.
#[tokio::test]
async fn reused_genesis_realm_and_idempotency_key_have_distinct_zero_write_conflicts() {
    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let accepted = unit(station.clone());
    let at = accepted.transactions[0].commit.committed_at;
    let PcrGenesisCommitOutcome::Committed(result) =
        store.admit_pcr_genesis_unit(&accepted, at).await.unwrap()
    else {
        panic!("first PCR genesis must commit");
    };
    assert_eq!(unit_footprint(&pool, &accepted).await, ACCEPTED_FOOTPRINT);

    let rekey = |mut unit: PcrGenesisCommitUnit, digest: Hash| {
        unit.submission.idempotency_key =
            IdempotencyKey::new(format!("pcr-genesis:{digest}")).unwrap();
        unit.submission.registration_request_digest = digest;
        unit.exact_request_body = serde_json::to_vec(&unit.submission).unwrap();
        unit.validate().unwrap();
        unit
    };

    let same_realm = rekey(accepted.clone(), hash("other-registration"));
    let replayed = store
        .pcr_genesis_replay(&same_realm.submission, &same_realm.exact_request_body)
        .await;
    assert!(
        matches!(&replayed, Err(PersistenceError::Conflict(code)) if code == "pcr_genesis_conflict"),
        "{replayed:?}"
    );
    let admitted = store.admit_pcr_genesis_unit(&same_realm, at).await;
    assert!(
        matches!(&admitted, Err(PersistenceError::Conflict(code)) if code == "pcr_genesis_conflict"),
        "{admitted:?}"
    );
    assert_eq!(unit_footprint(&pool, &accepted).await, ACCEPTED_FOOTPRINT);
    let mut conn = pool.get().await.unwrap();
    let foreign_key_receipts = diesel::sql_query(
        "SELECT COUNT(*) AS count FROM pcr_genesis_units WHERE idempotency_key=$1",
    )
    .bind::<Text, _>(same_realm.submission.idempotency_key.to_string())
    .get_result::<CountRow>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(foreign_key_receipts.count, 0);
    drop(conn);

    let same_key = rekey(
        unit(station.clone()),
        accepted.submission.registration_request_digest.clone(),
    );
    let replayed = store
        .pcr_genesis_replay(&same_key.submission, &same_key.exact_request_body)
        .await;
    assert!(is_duplicate_conflict(&replayed), "{replayed:?}");
    let admitted = store.admit_pcr_genesis_unit(&same_key, at).await;
    assert!(is_duplicate_conflict(&admitted), "{admitted:?}");
    assert_eq!(unit_footprint(&pool, &same_key).await, NO_FOOTPRINT);

    assert_eq!(
        store.admit_pcr_genesis_unit(&accepted, at).await.unwrap(),
        PcrGenesisCommitOutcome::Duplicate(result),
    );
    assert_eq!(unit_footprint(&pool, &accepted).await, ACCEPTED_FOOTPRINT);
}

#[tokio::test]
async fn genesis_uniqueness_uses_the_full_account_and_checks_its_archived_evidence() {
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let station = contract_station(&pool).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let mut options = DeviceHistoryFixtureOptions {
        local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
        ..Default::default()
    };
    let build = |options| {
        assemble(
            station.clone(),
            DeviceHistoryFixture::new_with(
                device_history_fixture::did_web_station(&station),
                options,
            ),
        )
    };
    let original = Box::new(build(options.clone()));
    options.founding_device_hpke_seed = [39; 32];
    let competing = Box::new(build(options));
    assert_eq!(
        original.submission.principal_id,
        competing.submission.principal_id
    );
    assert_ne!(
        original.submission.pcr_realm_id,
        competing.submission.pcr_realm_id
    );
    let at = original.transactions[0].commit.committed_at;
    store.admit_pcr_genesis_unit(&original, at).await.unwrap();
    assert!(
        matches!(store.pcr_genesis_replay(&competing.submission, &competing.exact_request_body).await,
        Err(PersistenceError::Conflict(code)) if code == "pcr_genesis_conflict")
    );
    assert!(matches!(store.admit_pcr_genesis_unit(&competing, at).await,
        Err(PersistenceError::Conflict(code)) if code == "pcr_genesis_conflict"));
    assert_eq!(unit_footprint(&pool, &original).await, ACCEPTED_FOOTPRINT);
    let mut conn = pool.get().await.unwrap();
    assert_eq!(diesel::sql_query(
        "UPDATE pcr_genesis_units SET registration_evidence_digest=$1 WHERE realm_id=$2 AND registration_evidence_digest=$3"
    )
    .bind::<Text, _>(arkret_canonical::sha256_digest(b"wrong evidence"))
    .bind::<Text, _>(original.submission.pcr_realm_id.as_str())
    .bind::<Text, _>(arkret_canonical::canonical_sha256(&original.submission.registration_did_evidence).unwrap())
    .execute(&mut *conn).await.unwrap(), 1);
    drop(conn);
    assert!(
        store
            .pcr_genesis_replay(&original.submission, &original.exact_request_body)
            .await
            .is_err()
    );
    assert!(store.admit_pcr_genesis_unit(&original, at).await.is_err());
}

#[tokio::test]
async fn current_principal_survives_index_eviction_and_refuses_missing_typed_current() {
    use coland_storage::{CurrentPrincipalRead, PrincipalResolutionStore};

    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let accepted = unit(station.clone());
    let at = accepted.transactions[0].commit.committed_at;
    let PcrGenesisCommitOutcome::Committed(result) =
        store.admit_pcr_genesis_unit(&accepted, at).await.unwrap()
    else {
        panic!("PCR genesis must commit");
    };
    let account = arkret_wire::AccountId::new(
        accepted.submission.principal_id.clone(),
        accepted.submission.account_authority_id.clone(),
    );
    let resolutions = coland_storage_postgres::PgPrincipalResolutionStore { pool: pool.clone() };
    let initial = resolutions.current_principal(&account).await.unwrap();
    assert_eq!(
        initial,
        CurrentPrincipalRead::Ready {
            pcr_realm_id: result.pcr_realm_id.clone(),
            projection: result.resolution.clone(),
        }
    );

    let mut conn = pool.get().await.unwrap();
    let evicted = diesel::sql_query(
        "DELETE FROM principal_resolutions WHERE principal_id=$1 AND station_id=$2",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    assert_eq!(evicted, 1);
    drop(conn);

    // Typed current remains authoritative without rebuilding a query index.
    assert_eq!(
        resolutions.current_principal(&account).await.unwrap(),
        initial
    );
    assert_eq!(
        unit_footprint(&pool, &accepted).await,
        GenesisFootprint {
            principal_resolutions: 0,
            ..ACCEPTED_FOOTPRINT
        }
    );
    let record = resolutions
        .for_realm(&result.pcr_realm_id)
        .await
        .unwrap()
        .expect("typed current is found by its PCR");
    assert_eq!(record.account_id, account);
    assert_eq!(
        record.genesis_event.event_id,
        accepted.transactions[0].event.event_id
    );
    assert_eq!(record.current_event.event_id, record.genesis_event.event_id);

    let devices = PgDeviceRevocationStore { pool: pool.clone() };
    let device_id = accepted.transactions[1]
        .event
        .payload
        .get("device_id")
        .unwrap()
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let device_at =
        accepted.transactions[2].commit.committed_at + jiff::SignedDuration::from_secs(1);
    assert_eq!(
        devices.pcr_device_generation(&account).await.unwrap(),
        Some(coland_storage::PcrDeviceGeneration {
            current_device_generation: 1
        })
    );
    assert_eq!(
        devices
            .pcr_device_admission(&account, &device_id, device_at)
            .await
            .unwrap(),
        arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    assert_eq!(
        resolutions.registered_genesis(&account).await.unwrap(),
        Some(accepted.transactions[0].event.clone())
    );

    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "DELETE FROM principal_resolution_current_states WHERE principal_id=$1 AND station_id=$2",
    )
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert_eq!(
        resolutions.current_principal(&account).await.unwrap(),
        CurrentPrincipalRead::Unavailable,
        "accepted genesis alone cannot replace missing typed current"
    );

    // Device authority has its own immutable origin and accepted family currents.
    assert_eq!(
        devices
            .pcr_device_admission(&account, &device_id, device_at)
            .await
            .unwrap(),
        arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    assert_eq!(
        resolutions.registered_genesis(&account).await.unwrap(),
        Some(accepted.transactions[0].event.clone())
    );

    assert!(matches!(
        resolutions
            .compare_and_set(None, record.clone())
            .await
            .unwrap(),
        coland_storage::PrincipalResolutionCasResult::Applied(_)
    ));
    assert_eq!(
        resolutions
            .compare_and_set(None, record.clone())
            .await
            .unwrap(),
        coland_storage::PrincipalResolutionCasResult::Conflict(Some(record))
    );
    assert_eq!(
        resolutions.current_principal(&account).await.unwrap(),
        CurrentPrincipalRead::Unavailable,
        "repairing a query index cannot establish typed current"
    );

    // An account without an accepted genesis anchor stays missing.
    let stranger = arkret_wire::AccountId::new(
        DidCoreId::new("ak:did_core:web:no-genesis.example").unwrap(),
        station,
    );
    assert_eq!(
        resolutions.current_principal(&stranger).await.unwrap(),
        CurrentPrincipalRead::Missing
    );
}

/// Station-sign one PCR successor Commit for `event` directly after `previous`.
fn station_successor(
    previous: &arkret_wire::StreamCommit,
    event: &arkret_wire::Event,
    station_did: &arkret_wire::Did,
    offset_seconds: i64,
) -> arkret_wire::StreamCommit {
    let mut commit = previous.clone();
    commit.stream_position = previous.stream_position + 1;
    commit.previous_commit_ref = Some(previous.commit_id.clone());
    commit.event_ref = event.event_id.clone();
    commit.committed_at = previous.committed_at + jiff::SignedDuration::from_secs(offset_seconds);
    let identity =
        arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    let unsigned = arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        DetachedSignatureContext::StreamCommit,
        DidUrl::new(format!("{station_did}#authority")).unwrap(),
        commit.committed_at,
        &SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    commit
}

struct PointerAuthor {
    issued_at: arkret_canonical::Timestamp,
    account: arkret_wire::AccountId,
    realm_id: RealmId,
    method: DidUrl,
    seed: [u8; 32],
}

impl PointerAuthor {
    #[allow(clippy::too_many_arguments)]
    fn record(
        &self,
        series: &BackupSeriesId,
        version: u64,
        previous: Vec<BackupSeriesId>,
        source: &StreamCommitId,
        authorize_event_id: &arkret_wire::EventId,
        generation: u64,
        signing_seed: [u8; 32],
    ) -> serde_json::Value {
        use arkret_models_kernel::events_payloads::key_backup::{
            ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
        };
        let unsigned = UnsignedKeyBackupActiveSeries::new(
            arkret_wire::ActorId::account(self.account.clone()),
            arkret_models_crypto::BackupKind::SecretStorage,
            series.clone(),
            (version > 1).then(|| source.clone()),
            version,
            previous,
            source.clone(),
            self.issued_at,
            self.method.clone(),
            ControllerBackupTrustAnchor {
                authorize_event_id: authorize_event_id.clone(),
                generation_ref: generation,
            },
        )
        .unwrap();
        let signature = SigningKey::from_bytes(&signing_seed)
            .sign(&unsigned.signing_payload_bytes().unwrap())
            .to_bytes();
        serde_json::to_value(
            unsigned
                .attach_signature(
                    arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                        signature,
                    ))
                    .unwrap(),
                )
                .unwrap(),
        )
        .unwrap()
    }

    fn event(&self, payload: serde_json::Value, nonce: u32) -> arkret_wire::Event {
        let issued_at: arkret_canonical::Timestamp =
            payload["issued_at"].as_str().unwrap().parse().unwrap();
        let event = arkret_wire::test_support::raw_event_at(
            EventKind::KeyBackupActiveSeries.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: self.realm_id.clone(),
            },
            self.account.principal_id.clone(),
            self.account.station_id.clone(),
            payload,
            issued_at + jiff::SignedDuration::from_millis(i64::from(nonce)),
        )
        .unwrap();
        device_history_fixture::sign_event(event, self.method.clone(), self.seed)
    }
}

#[derive(diesel::QueryableByName)]
struct PointerFootprint {
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    commits: i64,
    #[diesel(sql_type = BigInt)]
    pointers: i64,
}

async fn pointer_footprint(pool: &PgPool, realm_id: &RealmId) -> (i64, i64, i64) {
    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1) AS events, \
                (SELECT COUNT(*) FROM stream_commits WHERE realm_id=$1) AS commits, \
                (SELECT COUNT(*) FROM key_backup_active_series_current_states WHERE realm_id=$1) \
                  AS pointers",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<PointerFootprint>(&mut *conn)
    .await
    .unwrap();
    (row.events, row.commits, row.pointers)
}

#[tokio::test]
async fn key_backup_active_series_pointer_unit_commits_only_at_the_active_device_cut() {
    use coland_storage::{KeyBackupActiveSeriesCommitOutcome, KeyBackupActiveSeriesCommitWrite};

    let (pool, station) = contract_store().await;
    let fixture = fixture(&station);
    let author = PointerAuthor {
        issued_at: fixture.commits[0].committed_at + jiff::SignedDuration::from_hours(12 * 24),
        account: fixture.account.clone(),
        realm_id: RealmId::new(
            fixture.events[0]
                .require_realm_id()
                .expect("Realm event")
                .to_string(),
        )
        .unwrap(),
        method: fixture.device_verification_method.clone(),
        seed: fixture.founding_device_signing_seed,
    };
    let device = fixture.founding_device_id.clone();
    let station_did = fixture.station_did.clone();
    let did = fixture.did.clone();
    let genesis = assemble(station.clone(), fixture);
    let at = genesis.transactions[2].commit.committed_at;
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_pcr_genesis_unit(&genesis, at)
        .await
        .unwrap();
    let head = genesis.transactions[2].commit.clone();
    let authorize_id = genesis.transactions[1].event.event_id.clone();
    let create_id = genesis.transactions[0].event.event_id.clone();
    let authority = genesis.transactions[2].expected_authority.clone();
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let series = BackupSeriesId::new(format!("ak:backup_series:{}", uuid::Uuid::now_v7())).unwrap();
    let write = |event: arkret_wire::Event, commit: arkret_wire::StreamCommit| {
        KeyBackupActiveSeriesCommitWrite {
            commit: AuthorityCommitTransaction {
                expected_authority: authority.clone(),
                event,
                commit,
                producer_signer_fact: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            },
            queued_at: at,
        }
    };
    let baseline = pointer_footprint(&pool, &author.realm_id).await;
    assert_eq!(baseline, (3, 3, 0));

    // Every rejected candidate leaves no Event, Commit or pointer behind.
    let mut rejected = Vec::new();
    let other_seed = [91; 32];
    let cases: [(&str, serde_json::Value); 6] = [
        (
            "stale generation",
            author.record(
                &series,
                1,
                vec![],
                &head.commit_id,
                &authorize_id,
                2,
                author.seed,
            ),
        ),
        (
            "non-current authorization Event",
            author.record(
                &series,
                1,
                vec![],
                &head.commit_id,
                &create_id,
                1,
                author.seed,
            ),
        ),
        (
            "foreign record signature",
            author.record(
                &series,
                1,
                vec![],
                &head.commit_id,
                &authorize_id,
                1,
                other_seed,
            ),
        ),
        (
            "unaccepted source checkpoint",
            author.record(
                &series,
                1,
                vec![],
                &unrelated_commit_id(),
                &authorize_id,
                1,
                author.seed,
            ),
        ),
        (
            "source before device authorization",
            author.record(
                &series,
                1,
                vec![],
                &genesis.transactions[0].commit.commit_id,
                &authorize_id,
                1,
                author.seed,
            ),
        ),
        (
            "first pointer version gap",
            author.record(
                &series,
                2,
                vec![],
                &head.commit_id,
                &authorize_id,
                1,
                author.seed,
            ),
        ),
    ];
    for (nonce, (label, payload)) in cases.into_iter().enumerate() {
        let event = author.event(payload, nonce as u32 + 1);
        let commit = station_successor(&head, &event, &station_did, 1);
        rejected.push((
            label,
            backups
                .commit_active_series_pointer(write(event, commit))
                .await,
        ));
    }
    let valid = author.record(
        &series,
        1,
        vec![],
        &head.commit_id,
        &authorize_id,
        1,
        author.seed,
    );
    // A different device fragment has no current authorization at this cut.
    let foreign_method = author_with_method(
        &author,
        DidUrl::new(format!(
            "{did}#{}",
            DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7())).unwrap()
        ))
        .unwrap(),
    );
    let foreign_payload = foreign_method.record(
        &series,
        1,
        vec![],
        &head.commit_id,
        &authorize_id,
        1,
        author.seed,
    );
    let foreign_event = foreign_method.event(foreign_payload, 20);
    let foreign_commit = station_successor(&head, &foreign_event, &station_did, 1);
    rejected.push((
        "unauthorized device method",
        backups
            .commit_active_series_pointer(write(foreign_event, foreign_commit))
            .await,
    ));
    // The Commit must extend the confirmed PCR head, not an older position.
    let event = author.event(valid.clone(), 30);
    let mut behind = station_successor(&genesis.transactions[0].commit, &event, &station_did, 1);
    behind.stream_position = head.stream_position + 1;
    rejected.push((
        "Commit behind head",
        backups
            .commit_active_series_pointer(write(event, behind))
            .await,
    ));
    // A tampered producer proof is rejected even when the record is valid.
    let mut tampered = author.event(valid.clone(), 31);
    tampered.producer_proof.as_mut().unwrap().signature =
        Some(arkret_canonical::base64url_encode([0_u8; 64]));
    let tampered_commit = station_successor(&head, &tampered, &station_did, 1);
    rejected.push((
        "tampered producer proof",
        backups
            .commit_active_series_pointer(write(tampered, tampered_commit))
            .await,
    ));
    let expected_reasons = [
        ("stale generation", "backup_revision_stale"),
        (
            "non-current authorization Event",
            "device authorization that is not current",
        ),
        (
            "foreign record signature",
            "signature does not match the device key",
        ),
        (
            "unaccepted source checkpoint",
            "source checkpoint is not an accepted PCR Commit",
        ),
        (
            "source before device authorization",
            "source checkpoint is not an accepted PCR Commit",
        ),
        (
            "first pointer version gap",
            "key_backup_active_series_pointer_version_gap",
        ),
        ("unauthorized device method", "has no current authorization"),
        (
            "Commit behind head",
            "does not extend the confirmed PCR head",
        ),
        (
            "tampered producer proof",
            "producer proof does not match the device key",
        ),
    ];
    assert_eq!(rejected.len(), expected_reasons.len());
    for ((label, outcome), (expected_label, reason)) in rejected.iter().zip(expected_reasons) {
        assert_eq!(*label, expected_label);
        let error = outcome
            .as_ref()
            .err()
            .unwrap_or_else(|| panic!("{label} was accepted"))
            .to_string();
        assert!(
            error.contains(reason),
            "{label} failed for another reason: {error}"
        );
    }
    assert_eq!(
        pointer_footprint(&pool, &author.realm_id).await,
        baseline,
        "a rejected pointer candidate left a durable write"
    );
    assert!(matches!(
        backups
            .confirmed_active_series_for_device(&author.account, &device, at)
            .await
            .unwrap()
            .unwrap()
            .secret_storage,
        BackupActiveSeriesPointer::Absent {}
    ));

    // The generic authority path still refuses the pointer kind.
    let first = author.event(valid, 40);
    let first_commit = station_successor(&head, &first, &station_did, 1);
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .admit_event_transaction(&write(first.clone(), first_commit.clone()).commit, at)
            .await
            .is_err()
    );

    let committed = backups
        .commit_active_series_pointer(write(first.clone(), first_commit.clone()))
        .await
        .unwrap();
    assert_eq!(
        committed,
        KeyBackupActiveSeriesCommitOutcome::Committed(first_commit.clone())
    );
    assert_eq!(
        backups
            .commit_active_series_pointer(write(first.clone(), first_commit.clone()))
            .await
            .unwrap(),
        KeyBackupActiveSeriesCommitOutcome::Duplicate(first_commit.clone())
    );
    let mut other_commit = station_successor(&head, &first, &station_did, 2);
    other_commit.commit_id = unrelated_commit_id();
    assert!(
        backups
            .commit_active_series_pointer(write(first.clone(), other_commit))
            .await
            .is_err(),
        "the same Event under a different Commit is not a replay"
    );
    assert_eq!(pointer_footprint(&pool, &author.realm_id).await, (4, 4, 1));
    let active = backups
        .confirmed_active_series_for_device(&author.account, &device, at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.authority_commit_id, first_commit.commit_id);
    assert!(
        matches!(&active.secret_storage, BackupActiveSeriesPointer::Active { active_series_id, series_pointer_revision: 1, .. } if *active_series_id == series.clone())
    );
    let page = backups
        .confirmed_list_page_for_device(
            &author.account,
            &device,
            at,
            &KeyBackupListQuery {
                actor_id: arkret_wire::ActorId::account(author.account.clone()).to_string(),
                backup_kind: None,
                series_id: None,
                after: None,
                limit: 50,
            },
        )
        .await
        .unwrap();
    assert_eq!(page.active_series, active);

    // Successor: exactly +1 with the prior series retained. A same-version
    // fork and a version gap at the new head are both rejected.
    let next_series =
        BackupSeriesId::new(format!("ak:backup_series:{}", uuid::Uuid::now_v7())).unwrap();
    let fork = author.event(
        author.record(
            &next_series,
            1,
            vec![],
            &first_commit.commit_id,
            &authorize_id,
            1,
            author.seed,
        ),
        50,
    );
    let fork_commit = station_successor(&first_commit, &fork, &station_did, 1);
    assert!(
        backups
            .commit_active_series_pointer(write(fork, fork_commit))
            .await
            .is_err()
    );
    let gap = author.event(
        author.record(
            &next_series,
            3,
            vec![series.clone()],
            &first_commit.commit_id,
            &authorize_id,
            1,
            author.seed,
        ),
        51,
    );
    let gap_commit = station_successor(&first_commit, &gap, &station_did, 1);
    assert!(
        backups
            .commit_active_series_pointer(write(gap, gap_commit))
            .await
            .is_err()
    );
    assert_eq!(pointer_footprint(&pool, &author.realm_id).await, (4, 4, 1));
    // An earlier accepted checkpoint under the same generation is not stale.
    let second = author.event(
        author.record(
            &next_series,
            2,
            vec![series.clone()],
            &head.commit_id,
            &authorize_id,
            1,
            author.seed,
        ),
        52,
    );
    let second_commit = station_successor(&first_commit, &second, &station_did, 1);
    backups
        .commit_active_series_pointer(write(second, second_commit.clone()))
        .await
        .unwrap();

    // A fresh pool reads the same durable pointer and status cut.
    let restarted = Db::connect(&support::contract_database_url(), Default::default())
        .await
        .unwrap()
        .pool;
    let reread = PgKeyBackupStore { pool: restarted }
        .confirmed_active_series_for_device(&author.account, &device, at)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reread.authority_commit_id, second_commit.commit_id);
    assert!(
        matches!(&reread.secret_storage, BackupActiveSeriesPointer::Active { active_series_id, series_pointer_revision: 2, retained_superseded_series_ids, superseded_retention_revision: 1, .. } if *active_series_id == next_series && retained_superseded_series_ids == std::slice::from_ref(&series))
    );
    assert!(
        PgDeviceRevocationStore { pool: pool.clone() }
            .pcr_device_admission(&author.account, &device, at)
            .await
            .unwrap()
            == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );

    // The account-scoped read that freezes delete/unlock bases names the same
    // durable pointer and PCR head.
    assert_eq!(
        backups
            .confirmed_active_series(&author.account)
            .await
            .unwrap()
            .unwrap(),
        reread
    );
    // A typed row that lags the latest accepted pointer Commit, or is missing
    // while one exists, is unavailable -- never the older pointer or Absent.
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "UPDATE key_backup_active_series_current_states \
         SET current_commit_id=$2,current_event_id=$3,current_stream_position=$4 \
         WHERE realm_id=$1",
    )
    .bind::<Text, _>(author.realm_id.as_str())
    .bind::<Text, _>(first_commit.commit_id.as_str())
    .bind::<Text, _>(first.event_id.as_str())
    .bind::<BigInt, _>(first_commit.stream_position as i64)
    .execute(&mut *conn)
    .await
    .unwrap();
    assert!(
        backups
            .confirmed_active_series(&author.account)
            .await
            .is_err(),
        "a lagging typed pointer must not be served"
    );
    diesel::sql_query("DELETE FROM key_backup_active_series_current_states WHERE realm_id=$1")
        .bind::<Text, _>(author.realm_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
    assert!(
        backups
            .confirmed_active_series(&author.account)
            .await
            .is_err(),
        "a missing typed pointer after an accepted pointer Commit is not Absent"
    );
}

fn author_with_method(author: &PointerAuthor, method: DidUrl) -> PointerAuthor {
    PointerAuthor {
        issued_at: author.issued_at,
        account: author.account.clone(),
        realm_id: author.realm_id.clone(),
        method,
        seed: author.seed,
    }
}

#[derive(Debug, PartialEq, Eq, diesel::QueryableByName)]
struct AcceptedDeviceFootprint {
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    commits: i64,
    #[diesel(sql_type = BigInt)]
    authorizations: i64,
    #[diesel(sql_type = BigInt)]
    devices: i64,
}

async fn accepted_device_footprint(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &arkret_wire::AccountId,
) -> AcceptedDeviceFootprint {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1) AS events, \
                (SELECT COUNT(*) FROM stream_commits WHERE realm_id=$1) AS commits, \
                (SELECT COUNT(*) FROM pcr_device_authorization_current_states WHERE realm_id=$1) \
                  AS authorizations, \
                (SELECT COUNT(*) FROM devices WHERE actor_id=$2 AND verification_state='verified') \
                  AS devices",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(account.principal_id.as_str())
    .get_result::<AcceptedDeviceFootprint>(&mut *conn)
    .await
    .unwrap()
}

/// One `accepted_device` authorization of a fresh device, approved by
/// `approver` and signed with `producer_seed` under `method`. The target's
/// possession signature binds `possession_account`.
#[allow(clippy::too_many_arguments)]
fn accepted_device_event(
    account: &arkret_wire::AccountId,
    possession_account: &arkret_wire::AccountId,
    realm_id: &RealmId,
    approver: &DeviceId,
    method: &DidUrl,
    producer_seed: [u8; 32],
    device_seed: [u8; 32],
    not_before: arkret_canonical::Timestamp,
    generation: u64,
) -> (DeviceId, arkret_wire::Event) {
    use arkret_models_kernel::events_payloads::device_identity::{
        DeviceAuthorizationBindingKind, DeviceOrPrincipalRef,
    };

    let device = DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7())).unwrap();
    let payload = device_history_fixture::possession_with(
        possession_account,
        device_history_fixture::DeviceAuthorizationSpec {
            device_id: device.clone(),
            signing_seed: device_seed,
            hpke_seed: [device_seed[0].wrapping_add(1); 32],
            authorized_by: DeviceOrPrincipalRef::DeviceId(approver.clone()),
            not_before,
            expires_at: None,
            binding: DeviceAuthorizationBindingKind::AcceptedDevice,
            authorized_device_generation: generation,
        },
    );
    let event = device_history_fixture::sign_event(
        arkret_wire::test_support::raw_event(
            EventKind::DeviceAuthorize.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            account.principal_id.clone(),
            account.station_id.clone(),
            serde_json::to_value(&payload).unwrap(),
        )
        .unwrap(),
        method.clone(),
        producer_seed,
    );
    (device, event)
}

#[tokio::test]
async fn accepted_device_unit_admits_only_a_current_active_approver() {
    let (pool, station) = contract_store().await;
    let fixture = fixture(&station);
    let account = fixture.account.clone();
    let realm_id = RealmId::new(
        fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let did = fixture.did.clone();
    let station_did = fixture.station_did.clone();
    let device_a = fixture.founding_device_id.clone();
    let method_a = fixture.device_verification_method.clone();
    let seed_a = fixture.founding_device_signing_seed;
    let genesis = assemble(station.clone(), fixture);
    let at = genesis.transactions[2].commit.committed_at;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store.admit_pcr_genesis_unit(&genesis, at).await.unwrap();
    let head = genesis.transactions[2].commit.clone();
    let authority = genesis.transactions[2].expected_authority.clone();
    let tx =
        |event: arkret_wire::Event, commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
            expected_authority: authority.clone(),
            event,
            commit,
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };
    // The typed device_generation current is readable at the confirmed cut.
    assert_eq!(
        PgDeviceRevocationStore { pool: pool.clone() }
            .pcr_device_generation(&account)
            .await
            .unwrap(),
        Some(coland_storage::PcrDeviceGeneration {
            current_device_generation: 1,
        })
    );
    let before = accepted_device_footprint(&pool, &realm_id, &account).await;
    let refusal = async |event: &arkret_wire::Event, commit: arkret_wire::StreamCommit| {
        let error = store
            .admit_accepted_device_authorization(&tx(event.clone(), commit), at)
            .await
            .unwrap_err();
        assert_eq!(
            accepted_device_footprint(&pool, &realm_id, &account).await,
            before,
            "a refused accepted-device admission must write nothing"
        );
        error.conflict_code()
    };

    // The payload names a generation other than the current one.
    let (_, stale) = accepted_device_event(
        &account, &account, &realm_id, &device_a, &method_a, seed_a, [41; 32], at, 2,
    );
    assert_eq!(
        refusal(&stale, station_successor(&head, &stale, &station_did, 1)).await,
        Some(ConflictCode::DeviceGenerationFenced)
    );
    // A's method, but the producer proof is made with another key.
    let (_, forged) = accepted_device_event(
        &account, &account, &realm_id, &device_a, &method_a, [0x66; 32], [42; 32], at, 1,
    );
    assert_eq!(
        refusal(&forged, station_successor(&head, &forged, &station_did, 1)).await,
        Some(ConflictCode::SignatureInvalid)
    );
    // Signed by A's key under a method that names another device.
    let other_method = DidUrl::new(format!("{did}#ak:device:{}", uuid::Uuid::now_v7())).unwrap();
    let (_, misnamed) = accepted_device_event(
        &account,
        &account,
        &realm_id,
        &device_a,
        &other_method,
        seed_a,
        [43; 32],
        at,
        1,
    );
    assert_eq!(
        refusal(
            &misnamed,
            station_successor(&head, &misnamed, &station_did, 1)
        )
        .await,
        Some(ConflictCode::SignatureInvalid)
    );
    // The target possession signature commits to another account.
    let mallory = arkret_wire::AccountId::new(
        DidCoreId::new("ak:did_core:web:mallory.example").unwrap(),
        account.station_id.clone(),
    );
    let (_, foreign) = accepted_device_event(
        &account, &mallory, &realm_id, &device_a, &method_a, seed_a, [44; 32], at, 1,
    );
    assert_eq!(
        refusal(
            &foreign,
            station_successor(&head, &foreign, &station_did, 1)
        )
        .await,
        Some(ConflictCode::SignatureInvalid)
    );
    // A Commit that does not extend the confirmed PCR head.
    let (_, detached) = accepted_device_event(
        &account, &account, &realm_id, &device_a, &method_a, seed_a, [45; 32], at, 1,
    );
    assert_eq!(
        refusal(
            &detached,
            station_successor(&genesis.transactions[0].commit, &detached, &station_did, 1)
        )
        .await,
        Some(ConflictCode::CasConflict)
    );

    // A approves D at the current head: Event, Commit, typed authorization
    // and mirror are written together.
    let (device_d, approve_d) = accepted_device_event(
        &account, &account, &realm_id, &device_a, &method_a, seed_a, [46; 32], at, 1,
    );
    let commit_d = station_successor(&head, &approve_d, &station_did, 1);
    assert_eq!(
        store
            .admit_accepted_device_authorization(&tx(approve_d.clone(), commit_d.clone()), at)
            .await
            .unwrap(),
        AcceptedDeviceAuthorizationOutcome::Committed(commit_d.clone())
    );
    let accepted = accepted_device_footprint(&pool, &realm_id, &account).await;
    let selector = arkret_models_identity::SignerKeyQuerySelector::HistoricalEvent {
        sender: arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
            actor: arkret_wire::ActorId::account(account.clone()),
            device_id: device_a.clone(),
            verification_method: method_a.clone(),
            committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                event_id: approve_d.event_id.clone(),
                commit_id: commit_d.commit_id.clone(),
                stream_position: commit_d.stream_position,
            },
        },
    };
    let Some(arkret_models_identity::SignerKeyResolution::HistoricalResolved { key, .. }) = store
        .historical_self_pcr_producer_signer_key(&realm_id, &selector, &account)
        .await
        .unwrap()
    else {
        panic!("accepted Device authorization must retain its original approving signer")
    };
    assert_eq!(
        key.public_key_base64url.as_str(),
        arkret_canonical::base64url_encode(
            SigningKey::from_bytes(&seed_a).verifying_key().as_bytes(),
        )
    );
    assert_eq!(
        key.authorization_ref.event_id,
        genesis.transactions[1].event.event_id
    );
    let mut wrong = selector.clone();
    let arkret_models_identity::SignerKeyQuerySelector::HistoricalEvent {
        sender:
            arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice { device_id, .. },
    } = &mut wrong
    else {
        unreachable!()
    };
    *device_id = device_d.clone();
    assert!(
        store
            .historical_self_pcr_producer_signer_key(&realm_id, &wrong, &account)
            .await
            .unwrap()
            .is_none()
    );
    let other = arkret_wire::AccountId::new(
        account.principal_id.clone(),
        arkret_wire::DidCoreId::new("ak:did_core:web:other-station.example").unwrap(),
    );
    assert!(
        store
            .historical_self_pcr_producer_signer_key(&realm_id, &selector, &other)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        accepted,
        AcceptedDeviceFootprint {
            events: before.events + 1,
            commits: before.commits + 1,
            authorizations: before.authorizations + 1,
            devices: before.devices + 1,
        }
    );
    // An exact retry reads the stored Commit, whatever Commit it presents.
    assert_eq!(
        store
            .admit_accepted_device_authorization(
                &tx(
                    approve_d.clone(),
                    station_successor(&commit_d, &approve_d, &station_did, 5)
                ),
                at
            )
            .await
            .unwrap(),
        AcceptedDeviceAuthorizationOutcome::Duplicate(commit_d.clone())
    );
    // A second authorization of the same device is a duplicate conflict.
    let mut again = approve_d.clone();
    again.created_at += jiff::SignedDuration::from_millis(1);
    let again = device_history_fixture::sign_event(again, method_a.clone(), seed_a);
    let error = store
        .admit_accepted_device_authorization(
            &tx(
                again.clone(),
                station_successor(&commit_d, &again, &station_did, 1),
            ),
            at,
        )
        .await
        .unwrap_err();
    assert_eq!(error.conflict_code(), Some(ConflictCode::DuplicateConflict));
    assert_eq!(
        accepted_device_footprint(&pool, &realm_id, &account).await,
        accepted
    );

    // D is active at the cut, including after a fresh pool rebuilds it.
    let restarted = Db::connect(&support::contract_database_url(), Default::default())
        .await
        .unwrap()
        .pool;
    assert!(
        PgDeviceRevocationStore { pool: restarted }
            .pcr_device_admission(&account, &device_d, commit_d.committed_at)
            .await
            .unwrap()
            == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
}

#[tokio::test]
async fn accepted_revoke_terminal_stops_only_the_target_of_two_active_devices() {
    use arkret_models_kernel::events_payloads::device_identity::{
        DeviceAuthorizationBindingKind, DeviceOrPrincipalRef,
    };
    use coland_storage::{KeyBackupActiveSeriesCommitOutcome, KeyBackupActiveSeriesCommitWrite};

    let (pool, station) = contract_store().await;
    let fixture = rotation_fixture(&station);
    let account = fixture.account.clone();
    register_rotation_account(&pool, &account).await;
    let realm_id = RealmId::new(
        fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let did = fixture.did.clone();
    let station_did = fixture.station_did.clone();
    let device_a = fixture.founding_device_id.clone();
    let author_a = PointerAuthor {
        issued_at: fixture.commits[0].committed_at + jiff::SignedDuration::from_mins(1),
        account: account.clone(),
        realm_id: realm_id.clone(),
        method: fixture.device_verification_method.clone(),
        seed: fixture.founding_device_signing_seed,
    };
    let genesis = assemble(station.clone(), fixture);
    let at = genesis.transactions[2].commit.committed_at;
    PgAuthorityCommitStore { pool: pool.clone() }
        .admit_pcr_genesis_unit(&genesis, at)
        .await
        .unwrap();
    let authority = genesis.transactions[2].expected_authority.clone();
    let authorize_a = genesis.transactions[1].event.event_id.clone();
    let status = PgDeviceRevocationStore { pool: pool.clone() };
    let backups = PgKeyBackupStore { pool: pool.clone() };
    let transactions = PgSecurityTransactionStore { pool: pool.clone() };
    let tx =
        |event: arkret_wire::Event, commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
            expected_authority: authority.clone(),
            event,
            commit,
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };

    // Device B is approved by A under the current generation.
    let device_b = DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7())).unwrap();
    let seed_b = [97; 32];
    let payload_b = device_history_fixture::possession_with(
        &account,
        device_history_fixture::DeviceAuthorizationSpec {
            device_id: device_b.clone(),
            signing_seed: seed_b,
            hpke_seed: [7; 32],
            authorized_by: DeviceOrPrincipalRef::DeviceId(device_a.clone()),
            not_before: at,
            expires_at: None,
            binding: DeviceAuthorizationBindingKind::AcceptedDevice,
            authorized_device_generation: 1,
        },
    );
    arkret_signatures::verify_device_authorize_possession(&payload_b, &account).unwrap();
    let authorize_b = device_history_fixture::sign_event(
        arkret_wire::test_support::raw_event(
            EventKind::DeviceAuthorize.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            account.principal_id.clone(),
            account.station_id.clone(),
            serde_json::to_value(&payload_b).unwrap(),
        )
        .unwrap(),
        author_a.method.clone(),
        author_a.seed,
    );
    let commit_b = station_successor(
        &genesis.transactions[2].commit,
        &authorize_b,
        &station_did,
        1,
    );
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .admit_event_transaction(&tx(authorize_b.clone(), commit_b.clone()), at)
            .await
            .is_err(),
        "generic admission must not authorize an accepted device"
    );
    assert_eq!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .admit_accepted_device_authorization(&tx(authorize_b.clone(), commit_b.clone()), at)
            .await
            .unwrap(),
        AcceptedDeviceAuthorizationOutcome::Committed(commit_b.clone())
    );
    let now = commit_b.committed_at;
    assert!(
        status
            .pcr_device_admission(&account, &device_a, now)
            .await
            .unwrap()
            == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    assert!(
        status
            .pcr_device_admission(&account, &device_b, now)
            .await
            .unwrap()
            == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    let author_b = PointerAuthor {
        issued_at: author_a.issued_at,
        account: account.clone(),
        realm_id: realm_id.clone(),
        method: DidUrl::new(format!("{did}#{device_b}")).unwrap(),
        seed: seed_b,
    };
    let before_proposal_list = device_list_position(&pool, &account, &account).await;
    assert!(
        before_proposal_list >= 2,
        "genesis and accepted-device each publish once"
    );

    // B, as an active device, may select the first series at this cut.
    let series_one =
        BackupSeriesId::new(format!("ak:backup_series:{}", uuid::Uuid::now_v7())).unwrap();
    let pointer_b = author_b.event(
        author_b.record(
            &series_one,
            1,
            vec![],
            &commit_b.commit_id,
            &authorize_b.event_id,
            1,
            seed_b,
        ),
        1,
    );
    let pointer_b_commit = station_successor(&commit_b, &pointer_b, &station_did, 1);
    assert!(matches!(
        backups
            .commit_active_series_pointer(KeyBackupActiveSeriesCommitWrite {
                commit: tx(pointer_b, pointer_b_commit.clone()),
                queued_at: now,
            })
            .await
            .unwrap(),
        KeyBackupActiveSeriesCommitOutcome::Committed(_)
    ));

    let revoke = device_history_fixture::sign_event(
        arkret_wire::test_support::raw_event(
            EventKind::DeviceRevoke.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            account.principal_id.clone(),
            account.station_id.clone(),
            serde_json::json!({
                "device_id": device_b,
                "revoked_by": device_a,
                "revoked_at": now.utc_datetime().strftime("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
                "reason": "device_lost"
            }),
        )
        .unwrap(),
        author_a.method.clone(),
        author_a.seed,
    );
    let covering = station_successor(&pointer_b_commit, &revoke, &station_did, 1);

    let write = coland_storage::DeviceRevokeWrite {
        approval: coland_test_support::approve_device_revoke(&account, &device_a, &revoke),
        commit: tx(revoke.clone(), covering.clone()),
        queued_at: now,
    };
    let mut mismatch = write.clone();
    mismatch.approval.device_generation += 1;
    assert!(transactions.commit_device_revoke(mismatch).await.is_err());
    assert_eq!(
        device_list_position(&pool, &account, &account).await,
        before_proposal_list
    );
    for _ in 0..2 {
        assert_eq!(
            transactions
                .commit_device_revoke(write.clone())
                .await
                .unwrap(),
            covering
        );
        assert_eq!(
            device_list_position(&pool, &account, &account).await,
            before_proposal_list + 1
        );
    }
    let decided_at = covering.committed_at;
    assert!(
        status
            .pcr_device_admission(&account, &device_b, decided_at)
            .await
            .unwrap()
            != arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    assert!(
        status
            .pcr_device_admission(&account, &device_a, decided_at)
            .await
            .unwrap()
            == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    assert!(
        backups
            .confirmed_active_series_for_device(&account, &device_b, decided_at)
            .await
            .is_err()
    );

    // A revoked device can no longer approve a new device.
    let (_, revoked_approval) = accepted_device_event(
        &account,
        &account,
        &realm_id,
        &device_b,
        &author_b.method,
        seed_b,
        [52; 32],
        decided_at,
        1,
    );
    let revoked_error = PgAuthorityCommitStore { pool: pool.clone() }
        .admit_accepted_device_authorization(
            &tx(
                revoked_approval.clone(),
                station_successor(&covering, &revoked_approval, &station_did, 2),
            ),
            decided_at,
        )
        .await
        .unwrap_err();
    assert_eq!(
        revoked_error.conflict_code(),
        Some(ConflictCode::DeviceRevoked)
    );

    // Replaying B's accepted authorization after the revocation returns the
    // stored Commit and re-admits nothing: B stays revoked at the new cut.
    assert_eq!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .admit_accepted_device_authorization(
                &tx(authorize_b.clone(), commit_b.clone()),
                decided_at,
            )
            .await
            .unwrap(),
        AcceptedDeviceAuthorizationOutcome::Duplicate(commit_b)
    );
}

/// The PCR Commit at `position`, read back from durable rows.
async fn commit_at_position(
    pool: &PgPool,
    realm_id: &RealmId,
    position: i64,
) -> arkret_wire::StreamCommit {
    #[derive(diesel::QueryableByName)]
    struct CommitRow {
        #[diesel(sql_type = Jsonb)]
        commit_json: serde_json::Value,
    }
    let mut conn = pool.get().await.unwrap();
    let row = diesel::sql_query(
        "SELECT commit_json FROM stream_commits WHERE realm_id=$1 AND stream_position=$2",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<BigInt, _>(position)
    .get_result::<CommitRow>(&mut *conn)
    .await
    .unwrap();
    serde_json::from_value(row.commit_json).unwrap()
}

#[derive(Debug, PartialEq, Eq, diesel::QueryableByName)]
struct PolicyFootprint {
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    commits: i64,
    #[diesel(sql_type = BigInt)]
    policies: i64,
    #[diesel(sql_type = BigInt)]
    policy_currents: i64,
}

async fn policy_footprint(
    pool: &PgPool,
    realm_id: &RealmId,
    account: &arkret_wire::AccountId,
) -> PolicyFootprint {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1) AS events, \
                (SELECT COUNT(*) FROM stream_commits WHERE realm_id=$1) AS commits, \
                (SELECT COUNT(*) FROM recovery_policies WHERE principal_id=$2 AND station_id=$3) \
                  AS policies, \
                (SELECT COUNT(*) FROM policy_current_states WHERE realm_id=$1) \
                  AS policy_currents",
    )
    .bind::<Text, _>(realm_id.as_str())
    .bind::<Text, _>(account.principal_id.as_str())
    .bind::<Text, _>(account.station_id.as_str())
    .get_result::<PolicyFootprint>(&mut *conn)
    .await
    .unwrap()
}

#[tokio::test]
async fn founding_recovery_policy_is_the_third_genesis_commit() {
    use coland_storage::RecoveryPolicyStore;
    let (pool, station) = contract_store().await;
    let fixture = fixture(&station);
    let account = fixture.account.clone();
    let realm = fixture.events[0].require_realm_id().unwrap().clone();
    let signed_policy = serde_json::to_value(&fixture.initial_policy).unwrap();
    let genesis = assemble(station, fixture);
    let commit = &genesis.transactions[2].commit;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let policies = coland_storage_postgres::PgRecoveryPolicyStore { pool: pool.clone() };
    for _ in 0..2 {
        store
            .admit_pcr_genesis_unit(&genesis, commit.committed_at)
            .await
            .unwrap();
        let active = policies
            .get_active_for_account(&account)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(active.version, 1);
        assert_eq!(active.raw_payload, signed_policy);
        assert_eq!(active.acceptance_basis, commit.commit_id);
        assert_eq!(
            policy_footprint(&pool, &realm, &account).await,
            PolicyFootprint {
                events: 3,
                commits: 3,
                policies: 1,
                policy_currents: 1
            }
        );
    }
}

#[tokio::test]
async fn recovery_policy_publication_unit_ratchets_under_the_pcr_cut() {
    use coland_storage::{
        RecoveryPolicyPublicationOutcome, RecoveryPolicyPublicationWrite, RecoveryPolicyStore,
    };

    let (pool, station) = contract_store().await;
    let fixture = fixture(&station);
    let account = fixture.account.clone();
    let realm_id = RealmId::new(
        fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let did = fixture.did.clone();
    let station_did = fixture.station_did.clone();
    let device_a = fixture.founding_device_id.clone();
    let method_a = fixture.device_verification_method.clone();
    let seed_a = fixture.founding_device_signing_seed;
    let initial_policy = fixture.initial_policy.clone();
    let founding_authorize: DeviceAuthorizePayload =
        serde_json::from_value(serde_json::to_value(&fixture.events[1].payload).unwrap()).unwrap();
    let initial_core = founding_authorize
        .account_generation_certificate
        .unwrap()
        .initial_recovery_policy;
    let genesis = assemble(station.clone(), fixture);
    let at = genesis.transactions[2].commit.committed_at;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store.admit_pcr_genesis_unit(&genesis, at).await.unwrap();
    let authority = genesis.transactions[2].expected_authority.clone();
    let tx =
        |event: arkret_wire::Event, commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
            expected_authority: authority.clone(),
            event,
            commit,
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };
    // A second device D, accepted by the founding device.
    let seed_d = [51; 32];
    let (device_d, approve_d) = accepted_device_event(
        &account, &account, &realm_id, &device_a, &method_a, seed_a, seed_d, at, 1,
    );
    let head = station_successor(&genesis.transactions[2].commit, &approve_d, &station_did, 1);
    store
        .admit_accepted_device_authorization(&tx(approve_d, head.clone()), at)
        .await
        .unwrap();
    let method_d = DidUrl::new(format!("{did}#{device_d}")).unwrap();
    let policies = coland_storage_postgres::PgRecoveryPolicyStore { pool: pool.clone() };
    let publish = async |event: &arkret_wire::Event, commit: arkret_wire::StreamCommit| {
        policies
            .commit_publication(RecoveryPolicyPublicationWrite {
                approval: None,
                commit: tx(event.clone(), commit),
                queued_at: at,
            })
            .await
    };
    let before = policy_footprint(&pool, &realm_id, &account).await;
    let author_policy = |policy: &arkret_models_crypto::RecoveryPolicy,
                         cert: Option<&arkret_wire::RecoveryPolicyCert>,
                         method: &DidUrl,
                         seed| {
        let mut payload = serde_json::json!({"policy_id": policy.policy_id, "value": policy});
        if let Some(cert) = cert {
            payload["recovery_policy_certificate"] = serde_json::to_value(cert).unwrap();
        }
        device_history_fixture::sign_event(
            arkret_wire::test_support::raw_event_at(
                EventKind::PolicySet.as_str(),
                arkret_wire::ScopeRef::Realm {
                    realm_id: realm_id.clone(),
                },
                account.principal_id.clone(),
                account.station_id.clone(),
                payload,
                policy.issued_at,
            )
            .unwrap(),
            method.clone(),
            seed,
        )
    };
    let v2_id = format!("ak:policy:{}", uuid::Uuid::now_v7());
    // A current-generation device other than the founder may rotate it.
    let mut next = initial_policy.clone();
    next.policy_id = arkret_wire::PolicyId::new(v2_id.clone()).unwrap();
    next.policy_revision = 2;
    next.supersedes_id = Some(initial_policy.policy_id.clone());
    next.issued_at = head.committed_at;
    next.signature_proof.verification_method = method_d.clone();
    next.signature_proof.signature = arkret_signatures::endpoint_auth::sign_endpoint_input(
        &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&next).unwrap(),
        &seed_d,
    )
    .unwrap();
    let missing = author_policy(&next, None, &method_d, seed_d);
    assert_eq!(
        publish(
            &missing,
            station_successor(&head, &missing, &station_did, 1)
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::FailedPrecondition)
    );
    assert_eq!(policy_footprint(&pool, &realm_id, &account).await, before);
    let material =
        arkret_crypto::identity_root::derive_identity_recovery_key_material(&[149; 32], 0).unwrap();
    let kid = initial_policy
        .methods
        .iter()
        .find_map(|method| {
            if let arkret_models_crypto::RecoveryMethod::RecoveryUnlock { keys } = method {
                Some(keys[0].verification_method.clone())
            } else {
                None
            }
        })
        .unwrap();
    let mut next_core = initial_core.clone();
    next_core.policy_revision = next.policy_revision;
    next_core.policy_digest =
        Hash::new(arkret_canonical::canonical_sha256(&next).unwrap()).unwrap();
    next_core.not_before = next.issued_at;
    let mut cert = arkret_wire::RecoveryPolicyCert {
        account_id: account.clone(),
        device_generation: 1,
        previous_policy_digest: Hash::new(
            arkret_canonical::canonical_sha256(&initial_core).unwrap(),
        )
        .unwrap(),
        policy: next_core,
        authority_proof: arkret_wire::EndpointAuthorityProof {
            method: arkret_wire::EndpointAuthorityMethod::RecoveryUnlock,
            signer_kids: vec![kid],
            device_witnesses: vec![],
            recovery_service_audience: None,
            signatures: vec![],
        },
        republication_device_approval: None,
    };
    use arkret_signatures::endpoint_auth::{
        recovery_policy_certificate_input, sign_endpoint_input,
    };
    cert.authority_proof.signatures = vec![
        sign_endpoint_input(
            &recovery_policy_certificate_input(&cert).unwrap(),
            &material.recovery_proof_seed,
        )
        .unwrap(),
    ];
    let mut stale = next.clone();
    stale.supersedes_id =
        Some(arkret_wire::PolicyId::new(format!("ak:policy:{}", uuid::Uuid::now_v7())).unwrap());
    stale.signature_proof.signature = sign_endpoint_input(
        &arkret_models_crypto::recovery_policy_signature_transcript_bytes(&stale).unwrap(),
        &seed_d,
    )
    .unwrap();
    let stale = author_policy(&stale, None, &method_d, seed_d);
    assert_eq!(
        publish(&stale, station_successor(&head, &stale, &station_did, 1))
            .await
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::RecoveryPolicySupersedesInvalid)
    );
    let forged = author_policy(&next, Some(&cert), &method_d, seed_a);
    assert_eq!(
        publish(&forged, station_successor(&head, &forged, &station_did, 1))
            .await
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::SignatureInvalid)
    );
    let v2 = author_policy(&next, Some(&cert), &method_d, seed_d);
    let commit_v2 = station_successor(&head, &v2, &station_did, 1);
    assert!(
        store
            .admit_event_transaction(&tx(v2.clone(), commit_v2.clone()), at)
            .await
            .is_err()
    );
    assert_eq!(policy_footprint(&pool, &realm_id, &account).await, before);
    // Imported current-row collision tests the recovery writer's family guard;
    // it does not model an admitted Agent management Policy.
    {
        use diesel::sql_types::Text;
        use diesel_async::RunQueryDsl;
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("INSERT INTO policy_current_states(realm_id,policy_id,current_commit_id,current_stream_position,current_event_id,value,updated_at) VALUES($1,$2,$3,0,'imported-agent-policy','{\"schema\":\"ak.schema.policy.v1\",\"policy_kind\":\"agent\"}',now())")
            .bind::<Text,_>(realm_id.as_str()).bind::<Text,_>(&v2_id)
            .bind::<Text,_>(head.commit_id.as_str()).execute(&mut conn).await.unwrap();
        let collision = policy_footprint(&pool, &realm_id, &account).await;
        let error = publish(&v2, commit_v2.clone()).await.unwrap_err();
        assert_eq!(
            error.conflict_code(),
            Some(ConflictCode::FailedPrecondition)
        );
        assert_eq!(
            policy_footprint(&pool, &realm_id, &account).await,
            collision
        );
        diesel::sql_query("DELETE FROM policy_current_states WHERE policy_id=$1")
            .bind::<Text, _>(&v2_id)
            .execute(&mut conn)
            .await
            .unwrap();
        assert_eq!(policy_footprint(&pool, &realm_id, &account).await, before);
    }

    assert!(matches!(
        publish(&v2, commit_v2.clone()).await.unwrap(),
        RecoveryPolicyPublicationOutcome::Committed(_)
    ));
    let active = policies
        .get_active_for_account(&account)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(active.policy_id, v2_id);
    assert_eq!(active.acceptance_basis, commit_v2.commit_id);
    let RecoveryPolicyPublicationOutcome::Duplicate(replayed) =
        publish(&v2, station_successor(&commit_v2, &v2, &station_did, 3))
            .await
            .unwrap()
    else {
        panic!("an exact retry is a duplicate");
    };
    assert_eq!(replayed.acceptance_basis, commit_v2.commit_id);
    let after_v2 = policy_footprint(&pool, &realm_id, &account).await;
    assert_eq!(after_v2.events, before.events + 1);
    assert_eq!(after_v2.commits, before.commits + 1);
    assert_eq!(after_v2.policies, before.policies + 1);
    assert_eq!(after_v2.policy_currents, before.policy_currents + 1);
    let material = store
        .realm_state_snapshot_material(&realm_id)
        .await
        .unwrap()
        .expect("PCR snapshot material");
    let current = material
        .current_state_entries
        .iter()
        .find(|entry| {
            matches!(
                entry,
                arkret_wire::CurrentState::Value {
                    selector: arkret_wire::CurrentSelector::Policy { policy_id },
                    ..
                } if policy_id.as_str() == v2_id
            )
        })
        .expect("recovery policy is materialized as registered policy current");
    let arkret_wire::CurrentState::Value {
        revision, value, ..
    } = current;
    assert_eq!(revision.commit_id, commit_v2.commit_id);
    assert_eq!(revision.stream_position, commit_v2.stream_position);
    assert_eq!(value, &active.raw_payload);
    // The PCR conflict-index marker followed both Commits: device status is
    // still readable at the new head.
    assert!(
        PgDeviceRevocationStore { pool: pool.clone() }
            .pcr_device_admission(&account, &device_a, commit_v2.committed_at)
            .await
            .unwrap()
            == arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
}

#[derive(Debug, PartialEq, Eq, diesel::QueryableByName)]
struct ProfileFootprint {
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    commits: i64,
    #[diesel(sql_type = BigInt)]
    profiles: i64,
    #[diesel(sql_type = BigInt)]
    versions: i64,
    #[diesel(sql_type = BigInt)]
    endorsements: i64,
}

/// Every durable row a profile or accountability admission can write for
/// these Realms.
async fn profile_footprint(pool: &PgPool, realms: &[&RealmId]) -> ProfileFootprint {
    let realms = realms
        .iter()
        .map(|realm| realm.as_str().to_owned())
        .collect::<Vec<_>>();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=ANY($1)) AS events, \
                (SELECT COUNT(*) FROM stream_commits WHERE realm_id=ANY($1)) AS commits, \
                (SELECT COUNT(*) FROM actor_profile_current_states WHERE realm_id=ANY($1)) \
                  AS profiles, \
                (SELECT COUNT(*) FROM actor_profile_result_versions v \
                   JOIN stream_commits c ON c.commit_id=v.commit_id \
                  WHERE c.realm_id=ANY($1)) AS versions, \
                (SELECT COUNT(*) FROM identity_accountability_current_states \
                  WHERE realm_id=ANY($1)) AS endorsements",
    )
    .bind::<diesel::sql_types::Array<Text>, _>(realms)
    .get_result::<ProfileFootprint>(&mut *conn)
    .await
    .unwrap()
}

/// One device-signed profile Event of `account` in its PCR.
fn profile_event(
    account: &arkret_wire::AccountId,
    realm_id: &RealmId,
    method: &DidUrl,
    seed: [u8; 32],
    kind: EventKind,
    payload: serde_json::Value,
) -> arkret_wire::Event {
    device_history_fixture::sign_event(
        arkret_wire::test_support::raw_event(
            kind.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            account.principal_id.clone(),
            account.station_id.clone(),
            payload,
        )
        .unwrap(),
        method.clone(),
        seed,
    )
}

/// One issuer-signed accountability grant whose inner proof is a compact
/// detached JWS by `proof_seed` over the registered binding transcript.
#[allow(clippy::too_many_arguments)]
fn accountability_grant_event(
    issuer: &arkret_wire::AccountId,
    realm_id: &RealmId,
    method: &DidUrl,
    seed: [u8; 32],
    proof_seed: [u8; 32],
    subject: &DidCoreId,
    scope: serde_json::Value,
    status: &str,
    not_before: arkret_canonical::Timestamp,
    expires_at: Option<arkret_canonical::Timestamp>,
) -> arkret_wire::Event {
    use arkret_models_kernel::governance::accountability::AccountabilityGrantPayload;
    let mut value = serde_json::json!({
        "schema": "ak.schema.accountability_grant.v1",
        "issuer_id": issuer.principal_id,
        "subject_id": subject,
        "accountability_scope": scope,
        "not_before": arkret_canonical::format_timestamp_canonical(not_before),
        "grant_status": status,
        "proof": {
            "verification_method": method,
            "payload_digest": format!("sha256:{}", "0".repeat(64)),
            "created_at": arkret_canonical::format_timestamp_canonical(not_before),
            "signature": "A".repeat(86)
        }
    });
    if let Some(expires_at) = expires_at {
        value["expires_at"] =
            serde_json::json!(arkret_canonical::format_timestamp_canonical(expires_at));
    }
    let mut grant: AccountabilityGrantPayload = serde_json::from_value(value).unwrap();
    let payload_digest = grant.payload_digest().unwrap();
    grant.proof.payload_digest = Some(payload_digest.clone());
    let unsigned = grant.proof.unsigned_with_digest(payload_digest);
    grant.proof = unsigned
        .finalize(arkret_signatures::sign_native_ed25519(
            &SigningKey::from_bytes(&proof_seed),
            &grant.canonical_proof_binding_bytes().unwrap(),
        ))
        .unwrap();
    device_history_fixture::sign_event(
        arkret_wire::test_support::raw_event(
            EventKind::IdentityAccountabilityGrant.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: realm_id.clone(),
            },
            issuer.principal_id.clone(),
            issuer.station_id.clone(),
            serde_json::to_value(&grant).unwrap(),
        )
        .unwrap(),
        method.clone(),
        seed,
    )
}

#[tokio::test]
async fn profile_update_commits_actor_profile_current_and_rejects_forbidden_patch() {
    use coland_storage::{
        ActorProfileAdmissionOutcome, ActorProfileAdmissionWrite, ActorProfileStore,
    };

    let (pool, station) = contract_store().await;
    let fixture = fixture(&station);
    let account = fixture.account.clone();
    let realm_id = RealmId::new(
        fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let station_did = fixture.station_did.clone();
    let method = fixture.device_verification_method.clone();
    let seed = fixture.founding_device_signing_seed;
    let genesis = assemble(station.clone(), fixture);
    let at = genesis.transactions[2].commit.committed_at;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store.admit_pcr_genesis_unit(&genesis, at).await.unwrap();
    let authority = genesis.transactions[2].expected_authority.clone();
    let head = genesis.transactions[2].commit.clone();
    let tx =
        |event: arkret_wire::Event, commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
            expected_authority: authority.clone(),
            event,
            commit,
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    let admit = async |event: &arkret_wire::Event, commit: arkret_wire::StreamCommit| {
        profiles
            .admit_profile(ActorProfileAdmissionWrite {
                commit: tx(event.clone(), commit),
                queued_at: at,
            })
            .await
    };

    let create = profile_event(
        &account,
        &realm_id,
        &method,
        seed,
        EventKind::ActorProfileCreate,
        serde_json::json!({"object": {
            "principal_id": account.principal_id,
            "actor_kind": "user",
            "display_name": "Alice",
            "profile_fields": {"biography": "first"}
        }}),
    );
    // The generic Event path cannot commit profile state.
    let create_commit = station_successor(&head, &create, &station_did, 1);
    assert!(
        store
            .admit_event_transaction(&tx(create.clone(), create_commit.clone()), at)
            .await
            .is_err()
    );
    let empty = profile_footprint(&pool, &[&realm_id]).await;
    let ActorProfileAdmissionOutcome::Committed(created) =
        admit(&create, create_commit.clone()).await.unwrap()
    else {
        panic!("the first profile Event commits");
    };
    let profile_id = arkret_wire::ActorProfileId::from_event_id(&create.event_id);
    assert_eq!(created.profile.id.as_ref(), Some(&profile_id));
    assert_eq!(created.profile.realm_id.as_ref(), Some(&realm_id));
    assert_eq!(created.commit, create_commit);
    assert_eq!(
        profiles
            .current_profile(&account)
            .await
            .unwrap()
            .unwrap()
            .profile,
        created.profile
    );
    let after_create = profile_footprint(&pool, &[&realm_id]).await;
    assert_eq!(
        after_create,
        ProfileFootprint {
            events: empty.events + 1,
            commits: empty.commits + 1,
            profiles: 1,
            versions: 1,
            endorsements: 0,
        }
    );
    // Exact replay returns the stored outcome and writes nothing.
    let ActorProfileAdmissionOutcome::Duplicate(replayed) = admit(
        &create,
        station_successor(&create_commit, &create, &station_did, 2),
    )
    .await
    .unwrap() else {
        panic!("an exact retry is a duplicate");
    };
    assert_eq!(replayed.commit, create_commit);
    assert_eq!(profile_footprint(&pool, &[&realm_id]).await, after_create);

    let refusal = async |event: &arkret_wire::Event| {
        let error = admit(
            event,
            station_successor(&create_commit, event, &station_did, 1),
        )
        .await
        .unwrap_err();
        assert_eq!(
            profile_footprint(&pool, &[&realm_id]).await,
            after_create,
            "a refused profile Event must write nothing"
        );
        error.conflict_code()
    };
    let update = |payload: serde_json::Value| {
        profile_event(
            &account,
            &realm_id,
            &method,
            seed,
            EventKind::ActorProfileUpdate,
            payload,
        )
    };
    // A second create against the PCR's accepted lineage.
    let second = profile_event(
        &account,
        &realm_id,
        &method,
        seed,
        EventKind::ActorProfileCreate,
        serde_json::json!({"object": {
            "principal_id": account.principal_id,
            "actor_kind": "user",
            "display_name": "Alice again"
        }}),
    );
    assert_eq!(
        refusal(&second).await,
        Some(ConflictCode::FailedPrecondition)
    );
    // actor_profile_id that is not the accepted create-derived id.
    let foreign = update(serde_json::json!({
        "actor_profile_id": arkret_wire::ActorProfileId::from_event_id(&second.event_id),
        "expected_commit_id": create_commit.commit_id,
        "patch": {"display_name": "Mallory"}
    }));
    assert_eq!(
        refusal(&foreign).await,
        Some(ConflictCode::FailedPrecondition)
    );
    // Create-locked and reducer-managed patch paths.
    for patch in [
        serde_json::json!({"principal_id": "ak:did_core:web:mallory.example"}),
        serde_json::json!({"actor_kind": "agent"}),
        serde_json::json!({"resolution.did": "did:web:mallory.example"}),
        serde_json::json!({"created_at": "2026-01-01T00:00:00.000Z"}),
    ] {
        let forbidden = update(serde_json::json!({
            "actor_profile_id": profile_id,
            "expected_commit_id": create_commit.commit_id,
            "patch": patch
        }));
        assert_eq!(
            refusal(&forbidden).await,
            Some(ConflictCode::SchemaViolation),
            "{patch}"
        );
    }
    // A revision from another row cannot authorize a guarded delta.
    let stale = update(serde_json::json!({
        "actor_profile_id": profile_id,
        "patch": {"display_name": "Alice C."},
        "expected_commit_id": arkret_wire::StreamCommitId::from_digest([0; 32])
    }));
    assert_eq!(
        refusal(&stale).await,
        Some(ConflictCode::CommitRevisionMismatch)
    );

    // A guarded delta commits with its derived update members.
    let delta = update(serde_json::json!({
        "actor_profile_id": profile_id,
        "patch": {"display_name": "Alice C.", "profile_fields.biography": {"$op": "unset"}},
    "expected_commit_id":create_commit.commit_id
    }));
    let delta_commit = station_successor(&create_commit, &delta, &station_did, 1);
    let ActorProfileAdmissionOutcome::Committed(updated) =
        admit(&delta, delta_commit.clone()).await.unwrap()
    else {
        panic!("the guarded update commits");
    };
    assert_eq!(updated.profile.display_name, "Alice C.");
    assert!(updated.profile.profile_fields.is_empty());
    assert_eq!(updated.profile.updated_by.as_ref(), Some(&delta.actor_id));
    assert_eq!(updated.profile.created_at, created.profile.created_at);
    let current = profiles.current_profile(&account).await.unwrap().unwrap();
    assert_eq!(current.profile, updated.profile);
    assert_eq!(current.event.event_id, delta.event_id);
    assert_eq!(current.commit, delta_commit);
    // Replaying the older create still answers with what that Event produced.
    let ActorProfileAdmissionOutcome::Duplicate(old) = admit(
        &create,
        station_successor(&delta_commit, &create, &station_did, 1),
    )
    .await
    .unwrap() else {
        panic!("an exact retry of the create is a duplicate");
    };
    assert_eq!(old.profile, created.profile);
}

#[tokio::test]
async fn profile_accountability_requires_active_grant_at_commit_cut() {
    use coland_storage::{
        AccountabilityGrantAdmissionOutcome, AccountabilityGrantAdmissionWrite,
        ActorProfileAdmissionOutcome, ActorProfileAdmissionWrite, ActorProfileStore,
    };

    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let admit_genesis = async |fixture: DeviceHistoryFixture| {
        let genesis = assemble(station.clone(), fixture);
        store
            .admit_pcr_genesis_unit(&genesis, genesis.transactions[2].commit.committed_at)
            .await
            .unwrap();
        genesis
    };
    let issuer_fixture = fixture(&station);
    let issuer = issuer_fixture.account.clone();
    let issuer_realm = RealmId::new(
        issuer_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let issuer_method = issuer_fixture.device_verification_method.clone();
    let issuer_seed = issuer_fixture.founding_device_signing_seed;
    let station_did = issuer_fixture.station_did.clone();
    let issuer_genesis = admit_genesis(issuer_fixture).await;
    let subject_fixture = fixture(&station);
    let subject = subject_fixture.account.clone();
    let subject_realm = RealmId::new(
        subject_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let subject_method = subject_fixture.device_verification_method.clone();
    let subject_seed = subject_fixture.founding_device_signing_seed;
    let subject_genesis = admit_genesis(subject_fixture).await;

    let tx = |authority: &coland_storage::CurrentRealmAuthority,
              event: arkret_wire::Event,
              commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
        expected_authority: authority.clone(),
        event,
        commit,
        producer_signer_fact: None,
        mls_state: None,
        welcomes: Vec::new(),
        recipient_queue_capacity: 0,
    };
    let issuer_authority = issuer_genesis.transactions[2].expected_authority.clone();
    let subject_authority = subject_genesis.transactions[2].expected_authority.clone();
    let issuer_head = issuer_genesis.transactions[2].commit.clone();
    let subject_head = subject_genesis.transactions[2].commit.clone();
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    let admit_profile = async |event: &arkret_wire::Event, commit: arkret_wire::StreamCommit| {
        profiles
            .admit_profile(ActorProfileAdmissionWrite {
                commit: tx(&subject_authority, event.clone(), commit.clone()),
                queued_at: commit.committed_at,
            })
            .await
    };
    let admit_grant = async |event: &arkret_wire::Event, commit: arkret_wire::StreamCommit| {
        profiles
            .admit_accountability_grant(AccountabilityGrantAdmissionWrite {
                commit: tx(&issuer_authority, event.clone(), commit.clone()),
                queued_at: commit.committed_at,
            })
            .await
    };
    let realms = [&issuer_realm, &subject_realm];
    // The profile's Commit instant is subject_head + 60s unless stated.
    let t0 = subject_head.committed_at;
    let expires_at = t0 + jiff::SignedDuration::from_secs(120);
    let accountable_create = profile_event(
        &subject,
        &subject_realm,
        &subject_method,
        subject_seed,
        EventKind::ActorProfileCreate,
        serde_json::json!({"object": {
            "principal_id": subject.principal_id,
            "actor_kind": "service",
            "display_name": "Endorsed service",
            "accountable_principal_ids": [issuer.principal_id]
        }}),
    );

    // No committed record: the whole Event is refused with zero writes.
    let before = profile_footprint(&pool, &realms).await;
    let missing = admit_profile(
        &accountable_create,
        station_successor(&subject_head, &accountable_create, &station_did, 60),
    )
    .await
    .unwrap_err();
    assert_eq!(
        missing.conflict_code(),
        Some(ConflictCode::AccountabilityGrantMissing)
    );
    assert_eq!(profile_footprint(&pool, &realms).await, before);

    // An inner proof by a key other than the issuer's active device fails.
    let forged = accountability_grant_event(
        &issuer,
        &issuer_realm,
        &issuer_method,
        issuer_seed,
        [0x5a; 32],
        &subject.principal_id,
        serde_json::json!("employment"),
        "active",
        t0 - jiff::SignedDuration::from_hours((1) * 24),
        Some(expires_at),
    );
    assert_eq!(
        admit_grant(
            &forged,
            station_successor(&issuer_head, &forged, &station_did, 1)
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::SignatureInvalid)
    );
    assert_eq!(profile_footprint(&pool, &realms).await, before);

    // The issuer endorses the subject; the typed current row lands with the
    // Commit and an exact retry writes nothing.
    let grant = accountability_grant_event(
        &issuer,
        &issuer_realm,
        &issuer_method,
        issuer_seed,
        issuer_seed,
        &subject.principal_id,
        serde_json::json!(["employment"]),
        "active",
        t0 - jiff::SignedDuration::from_hours((1) * 24),
        Some(expires_at),
    );
    let grant_commit = station_successor(&issuer_head, &grant, &station_did, 1);
    let AccountabilityGrantAdmissionOutcome::Committed(endorsed) =
        admit_grant(&grant, grant_commit.clone()).await.unwrap()
    else {
        panic!("the issuer's grant commits");
    };
    assert_eq!(endorsed.commit, grant_commit);
    assert_eq!(endorsed.realm_id, issuer_realm);
    let endorsed_footprint = profile_footprint(&pool, &realms).await;
    assert_eq!(endorsed_footprint.endorsements, 1);
    assert!(matches!(
        admit_grant(
            &grant,
            station_successor(&grant_commit, &grant, &station_did, 1)
        )
        .await
        .unwrap(),
        AccountabilityGrantAdmissionOutcome::Duplicate(_)
    ));
    assert_eq!(profile_footprint(&pool, &realms).await, endorsed_footprint);

    // A Commit instant after expires_at is outside the grant, whatever the
    // Event's own signed time says.
    let late = admit_profile(
        &accountable_create,
        station_successor(&subject_head, &accountable_create, &station_did, 180),
    )
    .await
    .unwrap_err();
    assert_eq!(
        late.conflict_code(),
        Some(ConflictCode::AccountabilityGrantMissing)
    );
    assert_eq!(profile_footprint(&pool, &realms).await, endorsed_footprint);

    // Inside the window the profile commits.
    let create_commit = station_successor(&subject_head, &accountable_create, &station_did, 60);
    let ActorProfileAdmissionOutcome::Committed(created) =
        admit_profile(&accountable_create, create_commit.clone())
            .await
            .unwrap()
    else {
        panic!("an endorsed profile commits");
    };
    assert_eq!(
        created.profile.accountable_principal_ids,
        Some(vec![issuer.principal_id.clone()])
    );

    // The issuer revokes the same exact set, spelled as the singleton string;
    // the revoke replaces the same typed current row.
    let revoke = accountability_grant_event(
        &issuer,
        &issuer_realm,
        &issuer_method,
        issuer_seed,
        issuer_seed,
        &subject.principal_id,
        serde_json::json!("employment"),
        "revoked",
        t0 - jiff::SignedDuration::from_hours((1) * 24),
        Some(expires_at),
    );
    let revoke_commit = station_successor(&grant_commit, &revoke, &station_did, 1);
    assert!(matches!(
        admit_grant(&revoke, revoke_commit).await.unwrap(),
        AccountabilityGrantAdmissionOutcome::Committed(_)
    ));
    let revoked_footprint = profile_footprint(&pool, &realms).await;
    assert_eq!(revoked_footprint.endorsements, 1);

    // A later update that keeps the declaration is refused at its Commit.
    let rename = profile_event(
        &subject,
        &subject_realm,
        &subject_method,
        subject_seed,
        EventKind::ActorProfileUpdate,
        serde_json::json!({
            "actor_profile_id": created.profile.id,
            "expected_commit_id": create_commit.commit_id,
            "patch": {"display_name": "Renamed service"}
        }),
    );
    let refused = admit_profile(
        &rename,
        station_successor(&create_commit, &rename, &station_did, 1),
    )
    .await
    .unwrap_err();
    assert_eq!(
        refused.conflict_code(),
        Some(ConflictCode::AccountabilityGrantMissing)
    );
    assert_eq!(profile_footprint(&pool, &realms).await, revoked_footprint);

    // Dropping the declaration is always admissible.
    let drop_declaration = profile_event(
        &subject,
        &subject_realm,
        &subject_method,
        subject_seed,
        EventKind::ActorProfileUpdate,
        serde_json::json!({
            "actor_profile_id": created.profile.id,
            "expected_commit_id": create_commit.commit_id,
            "patch": {"accountable_principal_ids": {"$op": "unset"}}
        }),
    );
    let ActorProfileAdmissionOutcome::Committed(cleared) = admit_profile(
        &drop_declaration,
        station_successor(&create_commit, &drop_declaration, &station_did, 1),
    )
    .await
    .unwrap() else {
        panic!("removing accountable principals commits");
    };
    assert_eq!(cleared.profile.accountable_principal_ids, None);
}

#[derive(Debug, PartialEq, Eq, diesel::QueryableByName)]
struct ProvisionFootprint {
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    commits: i64,
    #[diesel(sql_type = BigInt)]
    provisionings: i64,
    #[diesel(sql_type = BigInt)]
    endorsements: i64,
    #[diesel(sql_type = BigInt)]
    selectors: i64,
    #[diesel(sql_type = BigInt)]
    declarations: i64,
}

/// Every durable row an Agent provision admission can write for these
/// controller PCRs.
async fn provision_footprint(pool: &PgPool, realms: &[&RealmId]) -> ProvisionFootprint {
    let realms = realms
        .iter()
        .map(|realm| realm.as_str().to_owned())
        .collect::<Vec<_>>();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=ANY($1)) AS events, \
                (SELECT COUNT(*) FROM stream_commits WHERE realm_id=ANY($1)) AS commits, \
                (SELECT COUNT(*) FROM agent_provisioning_current_states \
                  WHERE realm_id=ANY($1)) AS provisionings, \
                (SELECT COUNT(*) FROM identity_accountability_current_states \
                  WHERE realm_id=ANY($1)) AS endorsements, \
                (SELECT COUNT(*) FROM agent_selector_claim_current_states \
                  WHERE realm_id=ANY($1)) AS selectors, \
                (SELECT COUNT(*) FROM agent_pcr_genesis_declaration_current_states \
                  WHERE realm_id=ANY($1)) AS declarations",
    )
    .bind::<diesel::sql_types::Array<Text>, _>(realms)
    .get_result::<ProvisionFootprint>(&mut *conn)
    .await
    .unwrap()
}

/// A forward-declared Agent PCR id: the retype of an event id no Event has.
fn declared_pcr_id(label: &str) -> RealmId {
    RealmId::from_event_id(&arkret_wire::EventId::from_digest(
        arkret_canonical::DigestSuite::Sha256,
        arkret_canonical::sha256_bytes(label.as_bytes()),
    ))
}

/// One controller-signed `ak.agent.provision` in the controller's own PCR.
#[allow(clippy::too_many_arguments)]
fn agent_provision_event(
    controller: &arkret_wire::AccountId,
    realm_id: &RealmId,
    method: &DidUrl,
    seed: [u8; 32],
    agent_id: &DidCoreId,
    agent_pcr_id: &RealmId,
    slug: &str,
    created_at: arkret_canonical::Timestamp,
    payload_created_at: arkret_canonical::Timestamp,
) -> arkret_wire::Event {
    let mut event = arkret_wire::test_support::raw_event_at(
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
            "agent_slug": slug,
            "accountability_scope": "agent_operator",
            "requested_scope_digest": format!("sha256:{}", "b".repeat(64)),
            "selector_visibility": "private",
            "created_at": arkret_canonical::format_timestamp_canonical(payload_created_at)
        }),
        created_at,
    )
    .unwrap();
    event.created_at = created_at;
    device_history_fixture::sign_event(event, method.clone(), seed)
}

#[tokio::test]
async fn agent_provision_commits_four_families_or_none() {
    use coland_storage::{
        ActorProfileStore, AgentProvisionAdmissionOutcome, AgentProvisionAdmissionWrite,
    };

    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let admit_genesis = async |fixture: DeviceHistoryFixture| {
        let genesis = assemble(station.clone(), fixture);
        store
            .admit_pcr_genesis_unit(&genesis, genesis.transactions[2].commit.committed_at)
            .await
            .unwrap();
        genesis
    };
    let controller_fixture = fixture(&station);
    let controller = controller_fixture.account.clone();
    let controller_realm = RealmId::new(
        controller_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let method = controller_fixture.device_verification_method.clone();
    let seed = controller_fixture.founding_device_signing_seed;
    let station_did = controller_fixture.station_did.clone();
    let controller_genesis = admit_genesis(controller_fixture).await;
    let other_fixture = fixture(&station);
    let other = other_fixture.account.clone();
    let other_realm = RealmId::new(
        other_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let other_method = other_fixture.device_verification_method.clone();
    let other_seed = other_fixture.founding_device_signing_seed;
    let other_genesis = admit_genesis(other_fixture).await;

    let tx = |authority: &coland_storage::CurrentRealmAuthority,
              event: arkret_wire::Event,
              commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
        expected_authority: authority.clone(),
        event,
        commit,
        producer_signer_fact: None,
        mls_state: None,
        welcomes: Vec::new(),
        recipient_queue_capacity: 0,
    };
    let controller_authority = controller_genesis.transactions[2]
        .expected_authority
        .clone();
    let other_authority = other_genesis.transactions[2].expected_authority.clone();
    let head = controller_genesis.transactions[2].commit.clone();
    let other_head = other_genesis.transactions[2].commit.clone();
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    let admit = async |authority: &coland_storage::CurrentRealmAuthority,
                       event: &arkret_wire::Event,
                       commit: arkret_wire::StreamCommit| {
        profiles
            .admit_agent_provision(AgentProvisionAdmissionWrite {
                commit: tx(authority, event.clone(), commit.clone()),
                queued_at: commit.committed_at,
            })
            .await
    };
    let realms = [&controller_realm, &other_realm];
    let signed_at = head.committed_at;
    let agent = DidCoreId::new(format!(
        "ak:did_core:webvh:z6mkfixture:agent-{}.example",
        uuid::Uuid::now_v7().simple()
    ))
    .unwrap();
    let agent_pcr = declared_pcr_id(&format!("{agent}:genesis"));
    let provision = |agent: &DidCoreId, pcr: &RealmId, slug: &str, payload_at| {
        agent_provision_event(
            &controller,
            &controller_realm,
            &method,
            seed,
            agent,
            pcr,
            slug,
            signed_at,
            payload_at,
        )
    };
    let before = provision_footprint(&pool, &realms).await;

    // Two signed times that disagree: refused before anything is written.
    let skewed = provision(
        &agent,
        &agent_pcr,
        "summary",
        signed_at + jiff::SignedDuration::from_millis(1),
    );
    assert_eq!(
        admit(
            &controller_authority,
            &skewed,
            station_successor(&head, &skewed, &station_did, 1)
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::SchemaViolation)
    );
    assert_eq!(provision_footprint(&pool, &realms).await, before);

    // The accepted provision writes the Event, its Commit and all four
    // typed results together; an exact retry writes nothing.
    let accepted = provision(&agent, &agent_pcr, "summary", signed_at);
    let accepted_commit = station_successor(&head, &accepted, &station_did, 1);
    let AgentProvisionAdmissionOutcome::Committed(record) =
        admit(&controller_authority, &accepted, accepted_commit.clone())
            .await
            .unwrap()
    else {
        panic!("the controller's provision commits");
    };
    assert_eq!(record.commit, accepted_commit);
    assert_eq!(record.declaration.agent_id, agent);
    assert_eq!(record.provisioning.principal_control_realm_id, agent_pcr);
    assert_eq!(
        record.selector.subject_account_id,
        arkret_wire::AccountId::new(agent.clone(), controller.station_id.clone())
    );
    assert_eq!(record.accountability.issuer_id, controller.principal_id);
    let committed = provision_footprint(&pool, &realms).await;
    assert_eq!(
        committed,
        ProvisionFootprint {
            events: before.events + 1,
            commits: before.commits + 1,
            provisionings: before.provisionings + 1,
            endorsements: before.endorsements + 1,
            selectors: before.selectors + 1,
            declarations: before.declarations + 1,
        }
    );
    assert!(matches!(
        admit(
            &controller_authority,
            &accepted,
            station_successor(&accepted_commit, &accepted, &station_did, 1)
        )
        .await
        .unwrap(),
        AgentProvisionAdmissionOutcome::Duplicate(_)
    ));
    assert_eq!(provision_footprint(&pool, &realms).await, committed);

    // A competing declaration for the very same Agent and Genesis
    // identifies the Genesis slot even when its prepared head is stale.
    let competing = provision(&agent, &agent_pcr, "summary-race", signed_at);
    assert_eq!(
        admit(
            &controller_authority,
            &competing,
            station_successor(&head, &competing, &station_did, 1)
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::AgentPcrGenesisDeclarationConflict)
    );
    assert_eq!(provision_footprint(&pool, &realms).await, committed);

    // Re-declaring the same Agent in this controller PCR, even for another
    // Agent PCR id, widens nothing and writes nothing.
    let redeclared = provision(
        &agent,
        &declared_pcr_id(&format!("{agent}:second")),
        "summary-2",
        signed_at,
    );
    assert_eq!(
        admit(
            &controller_authority,
            &redeclared,
            station_successor(&accepted_commit, &redeclared, &station_did, 1)
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::AgentProvisioningAlreadyDeclared)
    );
    assert_eq!(provision_footprint(&pool, &realms).await, committed);

    // Another Agent claiming the same Agent PCR id is refused in this PCR
    // and, through the Station's uniqueness index, from another controller.
    let second_agent = DidCoreId::new(format!("{agent}-b")).unwrap();
    let squatted = provision(&second_agent, &agent_pcr, "second", signed_at);
    assert_eq!(
        admit(
            &controller_authority,
            &squatted,
            station_successor(&accepted_commit, &squatted, &station_did, 1)
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::AgentPcrGenesisDeclarationConflict)
    );
    let foreign = agent_provision_event(
        &other,
        &other_realm,
        &other_method,
        other_seed,
        &second_agent,
        &agent_pcr,
        "second",
        other_head.committed_at,
        other_head.committed_at,
    );
    assert_eq!(
        admit(
            &other_authority,
            &foreign,
            station_successor(&other_head, &foreign, &station_did, 1)
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::AgentPcrGenesisDeclarationConflict)
    );
    assert_eq!(provision_footprint(&pool, &realms).await, committed);

    // The generic commit path never writes a provision on its own.
    let generic = provision(
        &second_agent,
        &declared_pcr_id(&format!("{agent}:generic")),
        "generic",
        signed_at,
    );
    store
        .queue_event(&generic, accepted_commit.committed_at)
        .await
        .unwrap();
    assert!(
        store
            .commit_transaction(&tx(
                &controller_authority,
                generic.clone(),
                station_successor(&accepted_commit, &generic, &station_did, 1),
            ))
            .await
            .is_err()
    );
    assert_eq!(
        provision_footprint(&pool, &realms).await.provisionings,
        committed.provisionings
    );
}

#[tokio::test]
async fn agent_profile_accountability_follows_the_provision_projection() {
    use coland_storage::{
        AccountabilityGrantAdmissionOutcome, AccountabilityGrantAdmissionWrite,
        ActorProfileAdmissionOutcome, ActorProfileAdmissionWrite, ActorProfileStore,
        AgentProvisionAdmissionOutcome, AgentProvisionAdmissionWrite,
    };

    let (pool, station) = contract_store().await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let admit_genesis = async |fixture: DeviceHistoryFixture| {
        let genesis = assemble(station.clone(), fixture);
        store
            .admit_pcr_genesis_unit(&genesis, genesis.transactions[2].commit.committed_at)
            .await
            .unwrap();
        genesis
    };
    let controller_fixture = fixture(&station);
    let controller = controller_fixture.account.clone();
    let controller_realm = RealmId::new(
        controller_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let controller_method = controller_fixture.device_verification_method.clone();
    let controller_seed = controller_fixture.founding_device_signing_seed;
    let station_did = controller_fixture.station_did.clone();
    let controller_genesis = admit_genesis(controller_fixture).await;
    // The endorsed subject: the profile unit decides accountability by the
    // profile principal, which the provision names as its agent_id.
    let agent_fixture = fixture(&station);
    let agent = agent_fixture.account.clone();
    let agent_realm = RealmId::new(
        agent_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let agent_method = agent_fixture.device_verification_method.clone();
    let agent_seed = agent_fixture.founding_device_signing_seed;
    let agent_genesis = admit_genesis(agent_fixture).await;

    let tx = |authority: &coland_storage::CurrentRealmAuthority,
              event: arkret_wire::Event,
              commit: arkret_wire::StreamCommit| AuthorityCommitTransaction {
        expected_authority: authority.clone(),
        event,
        commit,
        producer_signer_fact: None,
        mls_state: None,
        welcomes: Vec::new(),
        recipient_queue_capacity: 0,
    };
    let controller_authority = controller_genesis.transactions[2]
        .expected_authority
        .clone();
    let agent_authority = agent_genesis.transactions[2].expected_authority.clone();
    let controller_head = controller_genesis.transactions[2].commit.clone();
    let agent_head = agent_genesis.transactions[2].commit.clone();
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    let realms = [&controller_realm, &agent_realm];
    let t0 = agent_head.committed_at;

    let before_authorization = agent_provision_event(
        &controller,
        &controller_realm,
        &controller_method,
        controller_seed,
        &agent.principal_id,
        &declared_pcr_id(&format!("{}:genesis", agent.principal_id)),
        "endorsed",
        t0 - jiff::SignedDuration::from_hours((1) * 24),
        t0 - jiff::SignedDuration::from_hours((1) * 24),
    );
    let unchanged = profile_footprint(&pool, &realms).await;
    let unchanged_provision = provision_footprint(&pool, &realms).await;
    let before_authorization_commit =
        station_successor(&controller_head, &before_authorization, &station_did, 1);
    let error = profiles
        .admit_agent_provision(AgentProvisionAdmissionWrite {
            commit: tx(
                &controller_authority,
                before_authorization,
                before_authorization_commit.clone(),
            ),
            queued_at: before_authorization_commit.committed_at,
        })
        .await
        .unwrap_err();
    assert!(
        matches!(&error, PersistenceError::Conflict(reason) if reason == "Account Device historical producer is outside its accepted authorization window"),
        "a later target Commit cannot authorize an earlier producer proof: {error}"
    );
    assert_eq!(
        profile_footprint(&pool, &realms).await,
        unchanged,
        "pre-authorization proof leaves no durable admission"
    );
    assert_eq!(
        provision_footprint(&pool, &realms).await,
        unchanged_provision,
        "pre-authorization proof rolls back every provision family"
    );
    let provision = agent_provision_event(
        &controller,
        &controller_realm,
        &controller_method,
        controller_seed,
        &agent.principal_id,
        &declared_pcr_id(&format!("{}:genesis", agent.principal_id)),
        "endorsed",
        t0,
        t0,
    );
    let provision_commit = station_successor(&controller_head, &provision, &station_did, 1);
    let AgentProvisionAdmissionOutcome::Committed(provisioned) = profiles
        .admit_agent_provision(AgentProvisionAdmissionWrite {
            commit: tx(
                &controller_authority,
                provision.clone(),
                provision_commit.clone(),
            ),
            queued_at: provision_commit.committed_at,
        })
        .await
        .unwrap()
    else {
        panic!("the provision commits");
    };
    assert_eq!(provisioned.accountability.subject_id, agent.principal_id);
    let provisioned_footprint = profile_footprint(&pool, &realms).await;

    // The provision projection alone satisfies accountable_principal_ids.
    let create = profile_event(
        &agent,
        &agent_realm,
        &agent_method,
        agent_seed,
        EventKind::ActorProfileCreate,
        serde_json::json!({"object": {
            "principal_id": agent.principal_id,
            "actor_kind": "service",
            "display_name": "Provisioned agent",
            "accountable_principal_ids": [controller.principal_id]
        }}),
    );
    let create_commit = station_successor(&agent_head, &create, &station_did, 60);
    let ActorProfileAdmissionOutcome::Committed(created) = profiles
        .admit_profile(ActorProfileAdmissionWrite {
            commit: tx(&agent_authority, create.clone(), create_commit.clone()),
            queued_at: create_commit.committed_at,
        })
        .await
        .unwrap()
    else {
        panic!("a provision-endorsed profile commits");
    };
    assert_eq!(
        created.profile.accountable_principal_ids,
        Some(vec![controller.principal_id.clone()])
    );

    // An independent grant on the same exact set, spelled as a one-element
    // array, replaces the same row: here it revokes the endorsement.
    let revoke = accountability_grant_event(
        &controller,
        &controller_realm,
        &controller_method,
        controller_seed,
        controller_seed,
        &agent.principal_id,
        serde_json::json!(["agent_operator"]),
        "revoked",
        t0 - jiff::SignedDuration::from_hours((1) * 24),
        None,
    );
    let revoke_commit = station_successor(&provision_commit, &revoke, &station_did, 1);
    assert!(matches!(
        profiles
            .admit_accountability_grant(AccountabilityGrantAdmissionWrite {
                commit: tx(&controller_authority, revoke.clone(), revoke_commit.clone()),
                queued_at: revoke_commit.committed_at,
            })
            .await
            .unwrap(),
        AccountabilityGrantAdmissionOutcome::Committed(_)
    ));
    let revoked_footprint = profile_footprint(&pool, &realms).await;
    assert_eq!(
        revoked_footprint.endorsements,
        provisioned_footprint.endorsements
    );

    // The next update that keeps the declaration is refused at its Commit.
    let rename = profile_event(
        &agent,
        &agent_realm,
        &agent_method,
        agent_seed,
        EventKind::ActorProfileUpdate,
        serde_json::json!({
            "actor_profile_id": created.profile.id,
            "expected_commit_id": create_commit.commit_id,
            "patch": {"display_name": "Renamed agent"}
        }),
    );
    let refused = profiles
        .admit_profile(ActorProfileAdmissionWrite {
            commit: tx(
                &agent_authority,
                rename.clone(),
                station_successor(&create_commit, &rename, &station_did, 1),
            ),
            queued_at: create_commit.committed_at,
        })
        .await
        .unwrap_err();
    assert_eq!(
        refused.conflict_code(),
        Some(ConflictCode::AccountabilityGrantMissing)
    );
    assert_eq!(profile_footprint(&pool, &realms).await, revoked_footprint);
}

/// The position-zero Commit this Station signs for a new Realm's genesis.
fn station_genesis_commit(
    template: &arkret_wire::StreamCommit,
    event: &arkret_wire::Event,
    station_did: &arkret_wire::Did,
    committed_at: arkret_canonical::Timestamp,
) -> arkret_wire::StreamCommit {
    let realm_id = RealmId::from_event_id(&event.event_id);
    let mut commit = template.clone();
    commit.stream_ref = arkret_wire::StreamRef::Realm { realm_id };
    commit.stream_position = 0;
    commit.previous_commit_ref = None;
    commit.event_ref = event.event_id.clone();
    commit.governance_generation = 0;
    commit.authority_ref =
        arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(event.event_id.clone());
    commit.committed_at = committed_at;
    let identity =
        arkret_canonical::canonical::unsigned_value(&commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    let unsigned = arkret_canonical::canonical::unsigned_value(&commit, &["signature"]).unwrap();
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        DetachedSignatureContext::StreamCommit,
        DidUrl::new(format!("{station_did}#authority")).unwrap(),
        commit.committed_at,
        &SigningKey::from_bytes(&[83; 32]),
    )
    .unwrap();
    commit
}

#[derive(Debug, PartialEq, Eq, diesel::QueryableByName)]
struct AgentPcrFootprint {
    #[diesel(sql_type = BigInt)]
    authorities: i64,
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    commits: i64,
    #[diesel(sql_type = BigInt)]
    singletons: i64,
    #[diesel(sql_type = BigInt)]
    roots: i64,
    #[diesel(sql_type = BigInt)]
    statuses: i64,
    #[diesel(sql_type = BigInt)]
    resolutions: i64,
}

async fn agent_pcr_footprint(pool: &PgPool, realm: &RealmId) -> AgentPcrFootprint {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT (SELECT COUNT(*) FROM realm_authorities WHERE realm_id=$1) AS authorities, \
                (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1) AS events, \
                (SELECT COUNT(*) FROM stream_commits WHERE realm_id=$1) AS commits, \
                (SELECT COUNT(*) FROM realm_bootstrap_current_states WHERE realm_id=$1) \
                  AS singletons, \
                (SELECT COUNT(*) FROM realm_authority_root_current_states WHERE realm_id=$1) \
                  AS roots, \
                (SELECT COUNT(*) FROM agent_status_current_states \
                  WHERE realm_id=$1 AND value #>> '{}' = 'active') AS statuses, \
                (SELECT COUNT(*) FROM principal_resolutions WHERE pcr_realm_id=$1) AS resolutions",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<AgentPcrFootprint>(&mut *conn)
    .await
    .unwrap()
}

#[tokio::test]
async fn agent_pcr_genesis_requires_its_provision_declaration() {
    use coland_storage::{
        ActorProfileStore, AgentPcrGenesisAdmissionOutcome, AgentPcrGenesisAdmissionWrite,
        AgentProvisionAdmissionOutcome, AgentProvisionAdmissionWrite,
    };

    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station =
        historical_control_source::HistoricalControlStation::new("pcr-native-control", [83; 32]);
    let station = historical_station.core.clone();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
        .bind::<Text, _>(station.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let controller_fixture = DeviceHistoryFixture::new_with(
        historical_station.did.clone(),
        DeviceHistoryFixtureOptions {
            local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
            ..Default::default()
        },
    );
    historical_control_source::register_device(
        &controller_fixture.account,
        &controller_fixture.founding_device_id,
        &controller_fixture.events[1].event_id,
    );
    let controller = controller_fixture.account.clone();
    let controller_realm = RealmId::new(
        controller_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let method = controller_fixture.device_verification_method.clone();
    let seed = controller_fixture.founding_device_signing_seed;
    let station_did = controller_fixture.station_did.clone();
    let controller_genesis = assemble(station.clone(), controller_fixture);
    store
        .admit_pcr_genesis_unit(
            &controller_genesis,
            controller_genesis.transactions[2].commit.committed_at,
        )
        .await
        .unwrap();
    let controller_authority = controller_genesis.transactions[2]
        .expected_authority
        .clone();
    let head = controller_genesis.transactions[2].commit.clone();
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };

    let birth_key = ed25519_dalek::SigningKey::from_bytes(&[101; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(birth_key.verifying_key().as_bytes());
    let agent_did = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
    let agent_id = arkret_wire::project_did_to_core_id(&agent_did).unwrap();
    let requested_scope_digest =
        arkret_wire::Hash::new(format!("sha256:{}", "b".repeat(64))).unwrap();
    let genesis_salt =
        arkret_wire::GenesisSalt::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned())
            .unwrap();
    let method_history_head = arkret_canonical::sha256_digest(agent_did.as_str().as_bytes());
    let genesis_at = head.committed_at + jiff::SignedDuration::from_secs(5);
    let author = |executed_by: arkret_wire::ActorId, signing_seed: [u8; 32]| {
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
            "station_id": station,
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
        let mut raw = arkret_wire::test_support::raw_event_at(
            EventKind::RealmCreate.as_str(),
            arkret_wire::ScopeRef::RealmGenesis,
            agent_id.clone(),
            station.clone(),
            serde_json::to_value(create_payload).unwrap(),
            head.committed_at,
        )
        .unwrap();
        raw.executed_by = Some(executed_by);
        raw.authorization_ref = Some(
            arkret_wire::AuthorizationRef::new(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
                .unwrap(),
        );
        raw.refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        device_history_fixture::sign_event(raw, method.clone(), signing_seed)
    };
    let genesis = author(arkret_wire::ActorId::account(controller.clone()), seed);
    let agent_pcr = RealmId::from_event_id(&genesis.event_id);
    let authority = coland_storage::CurrentRealmAuthority {
        realm_id: agent_pcr.clone(),
        generation: 0,
        service_id: station.clone(),
        authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
            genesis.event_id.clone(),
        ),
        last_handoff_ref: None,
    };
    let admit = async |event: &arkret_wire::Event| {
        let commit = station_genesis_commit(&head, event, &station_did, genesis_at);
        let transaction = AuthorityCommitTransaction {
            expected_authority: coland_storage::CurrentRealmAuthority {
                realm_id: RealmId::from_event_id(&event.event_id),
                authority_ref: arkret_wire::StreamCommitAuthorityRef::GenesisOrChangeEvent(
                    event.event_id.clone(),
                ),
                ..authority.clone()
            },
            event: event.clone(),
            commit,
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        };
        historical_control_source::stage_registered_signed_candidate(&pool, &transaction).await;
        profiles
            .admit_agent_pcr_genesis(AgentPcrGenesisAdmissionWrite {
                commit: transaction,
                queued_at: genesis_at,
            })
            .await
    };
    let empty = agent_pcr_footprint(&pool, &agent_pcr).await;
    assert_eq!(empty.authorities + empty.events + empty.resolutions, 0);

    // No accepted provision declares this realm id: nothing materializes.
    assert_eq!(
        admit(&genesis).await.unwrap_err().conflict_code(),
        Some(ConflictCode::AgentPcrGenesisDeclarationMissing)
    );
    assert_eq!(agent_pcr_footprint(&pool, &agent_pcr).await, empty);

    // The controller provisions the Agent, forward-declaring this realm id.
    let provision = agent_provision_event(
        &controller,
        &controller_realm,
        &method,
        seed,
        &agent_id,
        &agent_pcr,
        "genesis",
        head.committed_at,
        head.committed_at,
    );
    let provision = device_history_fixture::sign_event(provision, method.clone(), seed);
    let provision_commit = station_successor(&head, &provision, &station_did, 1);
    assert!(matches!(
        profiles
            .admit_agent_provision(AgentProvisionAdmissionWrite {
                commit: AuthorityCommitTransaction {
                    expected_authority: controller_authority.clone(),
                    event: provision.clone(),
                    commit: provision_commit.clone(),
                    producer_signer_fact: None,
                    mls_state: None,
                    welcomes: Vec::new(),
                    recipient_queue_capacity: 0,
                },
                queued_at: provision_commit.committed_at,
            })
            .await
            .unwrap(),
        AgentProvisionAdmissionOutcome::Committed(_)
    ));

    // A service executor is not a controller account.
    let mut service_executed = genesis.clone();
    service_executed.executed_by = Some(arkret_wire::ActorId::service(
        controller.principal_id.clone(),
    ));
    let service_executed =
        device_history_fixture::sign_event(service_executed, method.clone(), seed);
    assert_eq!(
        admit(&service_executed).await.unwrap_err().conflict_code(),
        Some(ConflictCode::SchemaViolation)
    );
    // The Agent's service actor is not the Agent's account.
    let mut service_actor = genesis.clone();
    service_actor.actor_id = arkret_wire::ActorId::service(agent_id.clone());
    let service_actor = device_history_fixture::sign_event(service_actor, method.clone(), seed);
    assert!(admit(&service_actor).await.is_err());
    // A key other than the controller's active device does not sign it.
    let forged = author(
        arkret_wire::ActorId::account(controller.clone()),
        [0x5b; 32],
    );
    assert_eq!(forged.event_id, genesis.event_id);
    assert_eq!(
        admit(&forged).await.unwrap_err().conflict_code(),
        Some(ConflictCode::SignatureInvalid)
    );
    assert_eq!(agent_pcr_footprint(&pool, &agent_pcr).await, empty);

    // With the declaration accepted, the genesis creates the Agent PCR and
    // every registered create result at position zero.
    let AgentPcrGenesisAdmissionOutcome::Committed(commit) = admit(&genesis).await.unwrap() else {
        panic!("the declared Agent PCR genesis commits");
    };
    assert_eq!(commit.stream_position, 0);
    assert_eq!(
        commit.require_realm_id().expect("Realm commit").clone(),
        agent_pcr
    );
    assert_eq!(
        agent_pcr_footprint(&pool, &agent_pcr).await,
        AgentPcrFootprint {
            authorities: 1,
            events: 1,
            commits: 1,
            singletons: 2,
            roots: 1,
            statuses: 1,
            resolutions: 1,
        }
    );
    let created = agent_pcr_footprint(&pool, &agent_pcr).await;
    assert!(matches!(
        admit(&genesis).await.unwrap(),
        AgentPcrGenesisAdmissionOutcome::Duplicate(stored) if stored == commit
    ));
    assert_eq!(agent_pcr_footprint(&pool, &agent_pcr).await, created);
}

fn agent_key_authorization(
    agent_did: &arkret_wire::Did,
    controller: &arkret_wire::AccountId,
    issuer_device_id: &DeviceId,
    issuer_seed: [u8; 32],
    fragment: &str,
    runtime_seed: [u8; 32],
    at: arkret_canonical::Timestamp,
    expected_control: &arkret_wire::StreamCommit,
) -> serde_json::Value {
    let mut payload = coland_test_support::agent_origin::agent_key_authorization(
        agent_did,
        &controller.principal_id,
        fragment,
        runtime_seed,
        &expected_control.commit_id,
        at,
    );
    payload["audience"] = serde_json::json!([controller.station_id]);
    use arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload;
    use arkret_signatures::endpoint_auth::candidate::EndpointCapabilityProposal;
    use arkret_signatures::endpoint_auth::sign_endpoint_input;
    let mut payload: AgentKeyAuthorizePayload = serde_json::from_value(payload).unwrap();
    let proposal = EndpointCapabilityProposal {
        account_id: controller.clone(),
        device_generation: 1,
        delegation_depth: 1,
        issuer_device_id: issuer_device_id.clone(),
        endpoint_subject: arkret_wire::EndpointSubject::OwnedAgentRuntime {
            agent_id: payload.agent_id.clone(),
            key_id: arkret_wire::AgentKeyId::new(payload.key_id.as_str()).unwrap(),
            verification_method: payload.public_key.verification_method.clone(),
            signing_key: payload.public_key.key.clone(),
            agent_key_scope_digest: Hash::new(
                arkret_canonical::canonical_sha256(&payload.agent_key_scope).unwrap(),
            )
            .unwrap(),
        },
        candidate_issued_at: at,
        not_before: at,
        expires_at: at + jiff::SignedDuration::from_hours(24),
    };
    let proof = proposal
        .clone()
        .with_candidate_pop(
            sign_endpoint_input(&proposal.signing_input().unwrap(), &runtime_seed).unwrap(),
        )
        .unwrap();
    let issuer_signature = sign_endpoint_input(
        &proof.issuer_signing_input(&proposal, at).unwrap(),
        &issuer_seed,
    )
    .unwrap();
    let issuer_key = arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&issuer_seed)
            .verifying_key()
            .to_bytes(),
    ))
    .unwrap();
    let cert = proof
        .finish(&proposal, at, &issuer_key, issuer_signature)
        .unwrap();
    payload.expires_at = Some(cert.expires_at);
    payload.endpoint_capability_certificate = Some(cert);
    serde_json::to_value(payload).unwrap()
}

#[derive(Debug, PartialEq, Eq, diesel::QueryableByName)]
struct AgentControlFootprint {
    #[diesel(sql_type = BigInt)]
    events: i64,
    #[diesel(sql_type = BigInt)]
    active_keys: i64,
    #[diesel(sql_type = Text)]
    status: String,
}

async fn agent_control_footprint(pool: &PgPool, realm: &RealmId) -> AgentControlFootprint {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT (SELECT COUNT(*) FROM canonical_events WHERE realm_id=$1) AS events, \
                (SELECT COUNT(*) FROM agent_key_current_states k, \
                   jsonb_array_elements(jsonb_build_array(k.value)) a \
                  WHERE k.realm_id=$1 AND a->'value'->'public_key' ? 'verification_method') AS active_keys, \
                (SELECT value #>> '{}' FROM agent_status_current_states WHERE realm_id=$1) \
                  AS status",
    )
    .bind::<Text, _>(realm.as_str())
    .get_result::<AgentControlFootprint>(&mut *conn)
    .await
    .unwrap()
}

#[tokio::test]
async fn agent_key_and_lifecycle_commit_only_through_the_control_unit() {
    use coland_storage::{
        ActorProfileStore, AgentControlAdmissionOutcome, AgentControlAdmissionWrite,
        AgentPcrGenesisAdmissionWrite, AgentProvisionAdmissionWrite,
    };

    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station =
        historical_control_source::HistoricalControlStation::new("pcr-native-control", [83; 32]);
    let station = historical_station.core.clone();
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("INSERT INTO device_inventory_station(singleton,station_id) VALUES(TRUE,$1)")
        .bind::<Text, _>(station.as_str())
        .execute(&mut conn)
        .await
        .unwrap();
    drop(conn);
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let admit_genesis = async |fixture: DeviceHistoryFixture| {
        let genesis = assemble(station.clone(), fixture);
        store
            .admit_pcr_genesis_unit(&genesis, genesis.transactions[2].commit.committed_at)
            .await
            .unwrap();
        genesis
    };
    let controller_fixture = DeviceHistoryFixture::new_with(
        historical_station.did.clone(),
        DeviceHistoryFixtureOptions {
            local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
            ..Default::default()
        },
    );
    historical_control_source::register_device(
        &controller_fixture.account,
        &controller_fixture.founding_device_id,
        &controller_fixture.events[1].event_id,
    );
    let controller = controller_fixture.account.clone();
    let controller_realm = RealmId::new(
        controller_fixture.events[0]
            .require_realm_id()
            .expect("Realm event")
            .to_string(),
    )
    .unwrap();
    let method = controller_fixture.device_verification_method.clone();
    let seed = controller_fixture.founding_device_signing_seed;
    let station_did = controller_fixture.station_did.clone();
    let controller_device = controller_fixture.founding_device_id.clone();
    let controller_genesis = admit_genesis(controller_fixture).await;
    let stranger_fixture = DeviceHistoryFixture::new_with(
        historical_station.did.clone(),
        DeviceHistoryFixtureOptions {
            local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
            ..Default::default()
        },
    );
    historical_control_source::register_device(
        &stranger_fixture.account,
        &stranger_fixture.founding_device_id,
        &stranger_fixture.events[1].event_id,
    );
    let stranger = stranger_fixture.account.clone();
    let stranger_method = stranger_fixture.device_verification_method.clone();
    let stranger_seed = stranger_fixture.founding_device_signing_seed;
    let stranger_device = stranger_fixture.founding_device_id.clone();
    admit_genesis(stranger_fixture).await;
    let head = controller_genesis.transactions[2].commit.clone();
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    let tx = |event: arkret_wire::Event, commit: arkret_wire::StreamCommit| {
        let authority = coland_storage::CurrentRealmAuthority {
            realm_id: commit.require_realm_id().expect("Realm fixture").clone(),
            generation: 0,
            service_id: station.clone(),
            authority_ref: commit.authority_ref.clone(),
            last_handoff_ref: None,
        };
        AuthorityCommitTransaction {
            expected_authority: authority,
            event,
            commit,
            producer_signer_fact: None,
            mls_state: None,
            welcomes: Vec::new(),
            recipient_queue_capacity: 0,
        }
    };

    // Provision and found the Agent.
    let birth_key = ed25519_dalek::SigningKey::from_bytes(&[101; 32]);
    let multibase =
        arkret_canonical::ed25519_pubkey_to_did_key_multibase(birth_key.verifying_key().as_bytes());
    let agent_did = arkret_wire::Did::new(format!("did:key:{multibase}")).unwrap();
    let agent_id = arkret_wire::project_did_to_core_id(&agent_did).unwrap();
    let agent = arkret_wire::AccountId::new(agent_id.clone(), station.clone());
    // The producer retains the exact private scope committed by the public provision.
    let submit = arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1;
    let actions =
        arkret_schema::agent_runtime_scope::complete_agent_runtime_scope([submit]).unwrap();
    let resources: Vec<_> = actions
        .iter()
        .map(|operation| serde_json::json!({"kind":"operation","operation":operation}))
        .collect();
    let requested_scope: arkret_models_collaboration::events_payloads::agent::AgentKeyScope =
        serde_json::from_value(serde_json::json!({"actions":actions,"resources":resources}))
            .unwrap();
    let requested_scope_digest =
        arkret_models_collaboration::agent_scope::agent_requested_scope_digest(
            &agent_id,
            &controller.principal_id,
            &requested_scope,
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
        head.committed_at,
    )
    .unwrap();
    genesis_raw.executed_by = Some(arkret_wire::ActorId::account(controller.clone()));
    genesis_raw.authorization_ref = Some(
        arkret_wire::AuthorizationRef::new(arkret_wire::OWNED_AGENT_BIRTH_ANCHOR_AUTHORITY_REF)
            .unwrap(),
    );
    genesis_raw
        .refresh_content_bound_identity_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let genesis = device_history_fixture::sign_event(genesis_raw, method.clone(), seed);
    let agent_pcr = RealmId::from_event_id(&genesis.event_id);
    let mut provision = agent_provision_event(
        &controller,
        &controller_realm,
        &method,
        seed,
        &agent_id,
        &agent_pcr,
        "control",
        head.committed_at,
        head.committed_at,
    );
    provision.payload.insert(
        "requested_scope_digest".to_owned(),
        serde_json::to_value(&requested_scope_digest).unwrap(),
    );
    let provision = device_history_fixture::sign_event(provision, method.clone(), seed);
    let provision_commit = station_successor(&head, &provision, &station_did, 1);
    profiles
        .admit_agent_provision(AgentProvisionAdmissionWrite {
            commit: tx(provision.clone(), provision_commit.clone()),
            queued_at: provision_commit.committed_at,
        })
        .await
        .unwrap();
    let genesis_commit = station_genesis_commit(
        &head,
        &genesis,
        &station_did,
        head.committed_at + jiff::SignedDuration::from_secs(2),
    );
    historical_control_source::admit_genesis(
        &profiles,
        &pool,
        AgentPcrGenesisAdmissionWrite {
            commit: tx(genesis.clone(), genesis_commit.clone()),
            queued_at: genesis_commit.committed_at,
        },
    )
    .await
    .unwrap();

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
    record.requested_scope = Some(serde_json::to_value(&requested_scope).unwrap());
    record.provision_event_refs = Some(serde_json::json!({
        "provision_event_id": provision.event_id,
        "initial_resolution": genesis.payload["object"]["initial_resolution"]
    }));
    coland_storage::AgentStore::put(
        &coland_storage_postgres::PgAgentStore { pool: pool.clone() },
        record,
    )
    .await
    .unwrap();

    let historical_store = coland_storage_postgres::PgAuthorityCommitStore { pool: pool.clone() };
    let producer_selector = |event: &arkret_wire::Event, commit: &arkret_wire::StreamCommit| {
        arkret_models_identity::SignerKeyQuerySelector::HistoricalEvent {
            sender: arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
                actor: event.actual_signer().clone(),
                device_id: controller_device.clone(),
                verification_method: method.clone(),
                committed_event_ref: arkret_models_identity::HistoricalTargetRef {
                    event_id: event.event_id.clone(),
                    commit_id: commit.commit_id.clone(),
                    stream_position: commit.stream_position,
                },
            },
        }
    };
    for (original, accepted) in [(&provision, &provision_commit), (&genesis, &genesis_commit)] {
        let selector = producer_selector(original, accepted);
        let frozen = coland_storage::ProducerPort::historical_self_pcr_producer_signer_key(
            &historical_store,
            &original.require_realm_id().expect("Realm event"),
            &selector,
            &controller,
        )
        .await
        .unwrap()
        .expect("original self admission freezes a key-only fact");
        assert_eq!(
            frozen
                .key()
                .unwrap()
                .authorization_ref
                .stream_ref
                .require_realm_id()
                .unwrap(),
            &controller_realm
        );
        let mut foreign = controller.clone();
        foreign.station_id =
            arkret_wire::DidCoreId::new("ak:did_core:web:foreign-history.example").unwrap();
        assert!(
            coland_storage::ProducerPort::historical_self_pcr_producer_signer_key(
                &historical_store,
                &original.require_realm_id().expect("Realm event"),
                &selector,
                &foreign
            )
            .await
            .unwrap()
            .is_none(),
            "recipient must equal complete actual Human producer"
        );
        let mut wrong = selector.clone();
        if let arkret_models_identity::SignerKeyQuerySelector::HistoricalEvent {
            sender:
                arkret_models_identity::HistoricalSignerKeyQuerySender::AccountDevice {
                    committed_event_ref,
                    ..
                },
        } = &mut wrong
        {
            committed_event_ref.stream_position += 1;
        }
        assert!(
            coland_storage::ProducerPort::historical_self_pcr_producer_signer_key(
                &historical_store,
                &original.require_realm_id().expect("Realm event"),
                &wrong,
                &controller
            )
            .await
            .unwrap()
            .is_none(),
            "target must preserve all four original coordinates"
        );
    }
    // Removing the original provenance must not be repaired from the still
    // present Agent/current delegation rows or from its canonical envelope.
    {
        let mut conn = pool.get().await.unwrap();
        #[derive(diesel::QueryableByName)]
        struct FrozenSource {
            #[diesel(sql_type = diesel::sql_types::Jsonb)]
            value: serde_json::Value,
        }
        let source: FrozenSource = diesel::sql_query("SELECT self_admission_provenance AS value FROM producer_signer_keys WHERE commit_id=$1").bind::<diesel::sql_types::Text,_>(genesis_commit.commit_id.as_str()).get_result(&mut *conn).await.unwrap();
        let mut wrong_source = source.value.clone();
        wrong_source["provision_ref"]["event_id"] = serde_json::json!(genesis.event_id);
        assert_ne!(wrong_source, source.value);
        diesel::sql_query(
            "UPDATE producer_signer_keys SET self_admission_provenance=$2 WHERE commit_id=$1",
        )
        .bind::<diesel::sql_types::Text, _>(genesis_commit.commit_id.as_str())
        .bind::<diesel::sql_types::Jsonb, _>(wrong_source)
        .execute(&mut *conn)
        .await
        .unwrap();
        drop(conn);
        assert!(
            coland_storage::ProducerPort::historical_self_pcr_producer_signer_key(
                &historical_store,
                &genesis.require_realm_id().expect("Realm event"),
                &producer_selector(&genesis, &genesis_commit),
                &controller
            )
            .await
            .unwrap()
            .is_none(),
            "current accepted Agent rows cannot replace the original delegation fact"
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query("UPDATE producer_signer_keys SET self_admission_provenance=NULL,self_admission_account=NULL,self_admission_kind=NULL WHERE commit_id=$1").bind::<diesel::sql_types::Text,_>(genesis_commit.commit_id.as_str()).execute(&mut *conn).await.unwrap();
        drop(conn);
        assert!(
            coland_storage::ProducerPort::historical_self_pcr_producer_signer_key(
                &historical_store,
                &genesis.require_realm_id().expect("Realm event"),
                &producer_selector(&genesis, &genesis_commit),
                &controller
            )
            .await
            .unwrap()
            .is_none(),
            "missing original admission provenance cannot be recovered from current state"
        );
        let mut conn = pool.get().await.unwrap();
        diesel::sql_query(
            "UPDATE producer_signer_keys SET self_admission_provenance=$2,self_admission_account=$3,self_admission_kind='agent_pcr_genesis' WHERE commit_id=$1",
        )
        .bind::<diesel::sql_types::Text, _>(genesis_commit.commit_id.as_str())
        .bind::<diesel::sql_types::Jsonb, _>(source.value)
        .bind::<diesel::sql_types::Jsonb,_>(serde_json::to_value(&controller).unwrap())
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    let t0 = genesis_commit.committed_at;
    let control = |executed_by: &arkret_wire::AccountId,
                   signer_method: &DidUrl,
                   signing_seed: [u8; 32],
                   kind: EventKind,
                   payload: serde_json::Value| {
        let mut event = arkret_wire::test_support::raw_event_for_actor_at(
            kind.as_str(),
            arkret_wire::ScopeRef::Realm {
                realm_id: agent_pcr.clone(),
            },
            arkret_wire::ActorId::account(agent.clone()),
            payload,
            t0,
        )
        .unwrap();
        event.executed_by = Some(arkret_wire::ActorId::account(executed_by.clone()));
        event.authorization_ref =
            Some(arkret_wire::AuthorizationRef::new(genesis.event_id.to_string()).unwrap());
        device_history_fixture::sign_event(event, signer_method.clone(), signing_seed)
    };
    let installation = arkret_wire::RuntimeInstallationId::new(
        "ak:runtime_installation:01964137-1000-7000-8000-000000000011",
    )
    .unwrap();
    let other_installation = arkret_wire::RuntimeInstallationId::new(
        "ak:runtime_installation:01964137-1000-7000-8000-000000000012",
    )
    .unwrap();
    let admit_at =
        async |event: &arkret_wire::Event,
               previous: &arkret_wire::StreamCommit,
               runtime_seed: Option<[u8; 32]>,
               installation: Option<arkret_wire::RuntimeInstallationId>| {
            let transaction = tx(
                event.clone(),
                station_successor(previous, event, &station_did, 1),
            );
            historical_control_source::stage_registered_signed_candidate(&pool, &transaction).await;
            let agent_runtime_key_claim = runtime_seed.map(|seed| {
                arkret_signatures::agent::build_agent_runtime_key_claim_with_installation(
                    &SigningKey::from_bytes(&seed),
                    agent.clone(),
                    event
                        .executed_by
                        .as_ref()
                        .unwrap()
                        .as_account_id()
                        .unwrap()
                        .clone(),
                    agent_pcr.clone(),
                    installation,
                    t0,
                    t0 + jiff::SignedDuration::from_mins(5),
                )
                .unwrap()
            });
            profiles
                .admit_agent_control_event(AgentControlAdmissionWrite {
                    commit: transaction,
                    queued_at: previous.committed_at,
                    agent_runtime_key_claim,
                })
                .await
        };
    let admit = async |event: &arkret_wire::Event,
                       previous: &arkret_wire::StreamCommit,
                       runtime_seed: Option<[u8; 32]>| {
        let installation = event
            .payload
            .get("runtime_installation_id")
            .map(|id| serde_json::from_value(id.clone()).unwrap());
        admit_at(event, previous, runtime_seed, installation).await
    };
    let committed =
        |outcome: Result<AgentControlAdmissionOutcome, PersistenceError>| match outcome.unwrap() {
            AgentControlAdmissionOutcome::Committed(commit) => commit,
            AgentControlAdmissionOutcome::Duplicate(_) => panic!("expected a fresh commit"),
        };
    let founded = agent_control_footprint(&pool, &agent_pcr).await;
    assert_eq!(founded.status, "active");
    assert_eq!(founded.active_keys, 0);

    // The first runtime key.
    let first = control(&controller, &method, seed, EventKind::AgentKeyAuthorize, {
        let mut payload = agent_key_authorization(
            &agent_did,
            &controller,
            &controller_device,
            seed,
            "runtime-1",
            [0x61; 32],
            t0,
            &genesis_commit,
        );
        payload["runtime_installation_id"] = serde_json::json!(installation);
        payload
    });
    for claim_id in [None, Some(other_installation.clone())] {
        let err = admit_at(&first, &genesis_commit, Some([0x61; 32]), claim_id)
            .await
            .unwrap_err();
        assert_eq!(err.conflict_code(), Some(ConflictCode::SchemaViolation));
    }
    let mut absent = serde_json::to_value(&first.payload).unwrap();
    absent
        .as_object_mut()
        .unwrap()
        .remove("runtime_installation_id");
    let absent = control(
        &controller,
        &method,
        seed,
        EventKind::AgentKeyAuthorize,
        absent,
    );
    assert_eq!(
        admit_at(
            &absent,
            &genesis_commit,
            Some([0x61; 32]),
            Some(installation.clone())
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::SchemaViolation)
    );
    assert_eq!(agent_control_footprint(&pool, &agent_pcr).await, founded);
    let first_commit = committed(admit(&first, &genesis_commit, Some([0x61; 32])).await);
    assert!(
        coland_storage::ProducerPort::historical_self_pcr_producer_signer_key(
            &historical_store,
            &agent_pcr,
            &producer_selector(&first, &first_commit),
            &controller
        )
        .await
        .unwrap()
        .is_some(),
        "controller Agent PCR Event keeps its original accepted provision/delegation fact"
    );
    assert!(matches!(
        admit(&first, &first_commit, Some([0x61; 32])).await.unwrap(),
        AgentControlAdmissionOutcome::Duplicate(stored) if stored == first_commit
    ));
    let keyed = agent_control_footprint(&pool, &agent_pcr).await;
    assert_eq!(keyed.active_keys, 1);

    for changed in [None, Some(other_installation.clone())] {
        let mut payload = agent_key_authorization(
            &agent_did,
            &controller,
            &controller_device,
            seed,
            "runtime-1",
            [0x61; 32],
            t0,
            &first_commit,
        );
        if let Some(id) = changed {
            payload["runtime_installation_id"] = serde_json::json!(id);
        }
        let renewal = control(
            &controller,
            &method,
            seed,
            EventKind::AgentKeyAuthorize,
            payload,
        );
        assert_eq!(
            admit(&renewal, &first_commit, None)
                .await
                .unwrap_err()
                .conflict_code(),
            Some(ConflictCode::FailedPrecondition)
        );
        assert_eq!(agent_control_footprint(&pool, &agent_pcr).await, keyed);
    }
    // A second key naming a stale control revision, a key the
    // controller's device did not sign, and an Event executed by another
    // account the provision does not bind all write nothing.
    let stale = control(
        &controller,
        &method,
        seed,
        EventKind::AgentKeyAuthorize,
        agent_key_authorization(
            &agent_did,
            &controller,
            &controller_device,
            seed,
            "runtime-2",
            [0x62; 32],
            t0,
            &genesis_commit,
        ),
    );
    assert_eq!(
        admit(&stale, &first_commit, Some([0x62; 32]))
            .await
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::CommitRevisionMismatch)
    );
    let forged = control(
        &controller,
        &method,
        [0x5c; 32],
        EventKind::AgentKeyAuthorize,
        agent_key_authorization(
            &agent_did,
            &controller,
            &controller_device,
            seed,
            "runtime-2",
            [0x62; 32],
            t0,
            &first_commit,
        ),
    );
    assert_eq!(
        admit(&forged, &first_commit, Some([0x62; 32]))
            .await
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::SignatureInvalid)
    );
    let hijacked = control(
        &stranger,
        &stranger_method,
        stranger_seed,
        EventKind::AgentKeyAuthorize,
        agent_key_authorization(
            &agent_did,
            &stranger,
            &stranger_device,
            stranger_seed,
            "runtime-2",
            [0x62; 32],
            t0,
            &first_commit,
        ),
    );
    assert_eq!(
        admit(&hijacked, &first_commit, Some([0x62; 32]))
            .await
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::FailedPrecondition)
    );
    assert_eq!(agent_control_footprint(&pool, &agent_pcr).await, keyed);

    // Replacement names the exact active set and swaps the key atomically.
    let second = control(&controller, &method, seed, EventKind::AgentKeyAuthorize, {
        let mut payload = agent_key_authorization(
            &agent_did,
            &controller,
            &controller_device,
            seed,
            "runtime-2",
            [0x62; 32],
            t0,
            &first_commit,
        );
        payload["runtime_installation_id"] = serde_json::json!(installation);
        payload
    });
    let second_commit = committed(admit(&second, &first_commit, Some([0x62; 32])).await);
    assert_eq!(
        agent_control_footprint(&pool, &agent_pcr).await.active_keys,
        1
    );

    // Revoking the superseded key finds nothing active; revoking the current
    // key empties the set.
    let revoke = |key: &str| {
        control(
            &controller,
            &method,
            seed,
            EventKind::AgentKeyRevoke,
            serde_json::json!({
                "agent_id": agent_id,
                "key_id": key,
                "revoked_by": controller.principal_id,
                "revoked_at": arkret_canonical::format_timestamp_canonical(t0)
            }),
        )
    };
    assert_eq!(
        admit(&revoke("runtime-1"), &second_commit, None)
            .await
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::ReducerProjectionFailed)
    );
    let revoked_commit = committed(admit(&revoke("runtime-2"), &second_commit, None).await);
    assert_eq!(
        agent_control_footprint(&pool, &agent_pcr).await.active_keys,
        0
    );

    let revoked = agent_control_footprint(&pool, &agent_pcr).await;
    assert!(
        matches!(admit(&revoke("runtime-2"), &revoked_commit, None).await.unwrap(),
        AgentControlAdmissionOutcome::Duplicate(stored) if stored == revoked_commit)
    );
    // A superseded fragment, a revoked fragment, and either raw key remain
    // reserved by original authorizations even when no current key survives.
    for (fragment, runtime_seed) in [
        ("runtime-1", [0x63; 32]),
        ("runtime-2", [0x63; 32]),
        ("runtime-3", [0x61; 32]),
        ("runtime-3", [0x62; 32]),
    ] {
        let payload = agent_key_authorization(
            &agent_did,
            &controller,
            &controller_device,
            seed,
            fragment,
            runtime_seed,
            t0,
            &revoked_commit,
        );
        let reused = control(
            &controller,
            &method,
            seed,
            EventKind::AgentKeyAuthorize,
            payload,
        );
        assert_eq!(
            admit(&reused, &revoked_commit, Some(runtime_seed))
                .await
                .unwrap_err()
                .conflict_code(),
            Some(ConflictCode::FailedPrecondition)
        );
        assert_eq!(agent_control_footprint(&pool, &agent_pcr).await, revoked);
    }

    // The lifecycle follows the registered FSM from its accepted status.
    let status = |kind: EventKind,
                  expected_commit_id: &arkret_wire::StreamCommitId,
                  previous: Option<&str>| {
        control(&controller, &method, seed, kind, {
            let mut value = serde_json::json!({
                "expected_commit_id": expected_commit_id,
                "status_changed_at": arkret_canonical::format_timestamp_canonical(t0)
            });
            if let Some(previous) = previous {
                value["expected_status"] = serde_json::json!(previous);
            }
            value
        })
    };
    let paused_commit = committed(
        admit(
            &status(EventKind::AgentPause, &genesis_commit.commit_id, None),
            &revoked_commit,
            None,
        )
        .await,
    );
    assert_eq!(
        agent_control_footprint(&pool, &agent_pcr).await.status,
        "paused"
    );
    assert_eq!(
        admit(
            &status(
                EventKind::AgentDeactivate,
                &genesis_commit.commit_id,
                Some("paused"),
            ),
            &paused_commit,
            None,
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::CommitRevisionMismatch)
    );
    assert_eq!(
        admit(
            &status(
                EventKind::AgentDeactivate,
                &paused_commit.commit_id,
                Some("active"),
            ),
            &paused_commit,
            None,
        )
        .await
        .unwrap_err()
        .conflict_code(),
        Some(ConflictCode::ReducerProjectionFailed)
    );
    let deactivated_commit = committed(
        admit(
            &status(
                EventKind::AgentDeactivate,
                &paused_commit.commit_id,
                Some("paused"),
            ),
            &paused_commit,
            None,
        )
        .await,
    );
    let terminal = agent_control_footprint(&pool, &agent_pcr).await;
    assert_eq!(terminal.status, "deactivated");

    // Terminal: no key may be attached again.
    let after = control(
        &controller,
        &method,
        seed,
        EventKind::AgentKeyAuthorize,
        agent_key_authorization(
            &agent_did,
            &controller,
            &controller_device,
            seed,
            "runtime-3",
            [0x63; 32],
            t0,
            &deactivated_commit,
        ),
    );
    assert_eq!(
        admit(&after, &deactivated_commit, Some([0x63; 32]))
            .await
            .unwrap_err()
            .conflict_code(),
        Some(ConflictCode::AgentDeactivated)
    );

    // The generic commit path never writes an Agent control Event.
    store
        .queue_event(&after, deactivated_commit.committed_at)
        .await
        .unwrap();
    assert!(
        store
            .commit_transaction(&tx(
                after.clone(),
                station_successor(&deactivated_commit, &after, &station_did, 1),
            ))
            .await
            .is_err()
    );
    assert_eq!(
        agent_control_footprint(&pool, &agent_pcr).await.active_keys,
        0
    );
    assert_eq!(terminal.status, "deactivated");
}

#[tokio::test]
async fn genesis_resolution_uses_event_time_when_station_acceptance_is_later() {
    use coland_storage::{CurrentPrincipalRead, PrincipalResolutionStore};
    let (pool, station) = contract_store().await;
    let mut accepted = unit(station);
    let mut previous = None;
    for tx in &mut accepted.transactions {
        tx.commit.committed_at += jiff::SignedDuration::from_secs(30);
        tx.commit.previous_commit_ref = previous.clone();
        let identity =
            arkret_canonical::canonical::unsigned_value(&tx.commit, &["commit_id", "signature"])
                .unwrap();
        tx.commit.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&identity).unwrap(),
        ));
        tx.commit.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(&tx.commit, &["signature"]).unwrap(),
            DetachedSignatureContext::StreamCommit,
            tx.commit.signature.verification_method.clone(),
            tx.commit.committed_at,
            &SigningKey::from_bytes(&device_history_fixture::STATION_AUTHORITY_SEED),
        )
        .unwrap();
        previous = Some(tx.commit.commit_id.clone());
    }
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let PcrGenesisCommitOutcome::Committed(result) = store
        .admit_pcr_genesis_unit(&accepted, accepted.transactions[2].commit.committed_at)
        .await
        .unwrap()
    else {
        panic!("genesis must commit")
    };
    assert_ne!(
        accepted.transactions[0].event.created_at,
        result.commits[0].committed_at
    );
    assert_eq!(
        result.resolution.updated_at,
        accepted.transactions[0].event.created_at
    );
    let account = arkret_wire::AccountId::new(
        result.principal_id.clone(),
        accepted.submission.account_authority_id.clone(),
    );
    let read = coland_storage_postgres::PgPrincipalResolutionStore { pool };
    assert_eq!(
        read.current_principal(&account).await.unwrap(),
        CurrentPrincipalRead::Ready {
            pcr_realm_id: result.pcr_realm_id,
            projection: result.resolution
        }
    );
}

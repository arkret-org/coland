//! RSVP current is an authority-ordered whole-entry register per responder.

#[path = "support/mls_public_fixture.rs"]
#[allow(dead_code)]
mod mls_public_fixture;
#[path = "support/ordinary_realm.rs"]
#[allow(dead_code)]
mod ordinary_realm;

use arkret_models_collaboration::objects::productivity::{
    RSVP_RESPONSE_CONTENT_TYPE, RsvpEntry, RsvpResponse, RsvpSetPayload, RsvpStatus,
};
use arkret_models_crypto::{
    EventContentMaterial, EventContentPreEncryptionHeader, EventContentRoutingContext, KeyBackup,
};
use arkret_wire::{EventId, EventKind, StrandId};
use coland_storage::{
    AuthorityCommitStore, AuthorityCommitTransaction, EventCommitRequest, EventCommitUnitOfWork,
};
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork, PgPool};
use coland_test_support::pcr_genesis::PcrGenesisFixture;
use coland_test_support::{device_authorization_history, human_content_backup, mls_content};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel_async::RunQueryDsl;
use ordinary_realm::{human_profile, next_request, next_request_for_actor, station};
use serde_json::{Value, json};

#[derive(Clone, diesel::QueryableByName, Debug, PartialEq)]
struct Current {
    #[diesel(sql_type = Text)]
    event_ref: String,
    #[diesel(sql_type = Jsonb)]
    occurrence: Value,
    #[diesel(sql_type = Jsonb)]
    responder_actor_id: Value,
    #[diesel(sql_type = Text)]
    current_commit_id: String,
    #[diesel(sql_type = BigInt)]
    current_stream_position: i64,
    #[diesel(sql_type = Jsonb)]
    value: Value,
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = BigInt)]
    count: i64,
}

#[derive(diesel::QueryableByName)]
struct RootRef {
    #[diesel(sql_type = Text)]
    authority_event_ref: String,
}

async fn root_event_ref(pool: &PgPool, realm_id: &arkret_wire::RealmId) -> String {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT authority_event_ref FROM realm_authority_root_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result::<RootRef>(&mut conn)
    .await
    .unwrap()
    .authority_event_ref
}

async fn current(pool: &PgPool, realm_id: &arkret_wire::RealmId) -> Option<Current> {
    use diesel::OptionalExtension as _;
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT event_ref,occurrence,responder_actor_id,current_commit_id,current_stream_position,value \
         FROM rsvp_current_states WHERE realm_id=$1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .get_result(&mut conn)
    .await
    .optional()
    .unwrap()
}

async fn realm_counts(pool: &PgPool, realm_id: &arkret_wire::RealmId) -> (i64, i64) {
    let mut conn = pool.get().await.unwrap();
    let events: Count =
        diesel::sql_query("SELECT COUNT(*) AS count FROM canonical_events WHERE realm_id=$1")
            .bind::<Text, _>(realm_id.as_str())
            .get_result(&mut conn)
            .await
            .unwrap();
    let commits: Count =
        diesel::sql_query("SELECT COUNT(*) AS count FROM realm_commits WHERE realm_id=$1")
            .bind::<Text, _>(realm_id.as_str())
            .get_result(&mut conn)
            .await
            .unwrap();
    (events.count, commits.count)
}

fn response(
    target: &StrandId,
    basis: &EventId,
    occurrence: Option<&str>,
    status: RsvpStatus,
) -> RsvpSetPayload {
    RsvpSetPayload {
        event_ref: target.clone(),
        occurrence: occurrence.map(str::to_owned),
        entry: RsvpEntry {
            schedule_basis_refs: vec![basis.clone()],
            response: Some(RsvpResponse {
                status,
                comment: None,
            }),
            encrypted_response: None,
        },
    }
}

struct RsvpSender {
    group: arkret_mls::ArkretMlsGroup,
    backup: KeyBackup,
    group_state_ref: EventId,
}

impl RsvpSender {
    async fn encrypted_request(
        &mut self,
        pool: &PgPool,
        previous: &AuthorityCommitTransaction,
        mut payload: RsvpSetPayload,
        at: chrono::DateTime<chrono::Utc>,
    ) -> EventCommitRequest {
        let actor = self.group.local_actor_id().signing_principal_id();
        let mut event = next_request(
            previous,
            EventKind::RsvpSet,
            actor,
            serde_json::to_value(&payload).unwrap(),
            at,
        )
        .authority_commit
        .event;
        let response = payload.entry.response.take().unwrap();
        response.validate().unwrap();
        let material = mls_content::retained_material(
            &self.group,
            &event,
            &self.group_state_ref,
            std::slice::from_ref(&self.backup),
        )
        .unwrap();
        let outer = material.outer_event.clone();
        let header = EventContentPreEncryptionHeader::reconstruct(
            "1.0",
            RSVP_RESPONSE_CONTENT_TYPE,
            arkret::EncryptedPayloadScheme::EpochContentAead,
            self.group.scope().clone(),
            EventKind::RsvpSet.as_str(),
            self.group.epoch(),
            self.group_state_ref.clone(),
            self.group.local_content_sender_domain().unwrap(),
            EventContentRoutingContext::None,
            material,
        )
        .unwrap();
        let bytes = arkret_canonical::canonical_json_bytes(&response).unwrap();
        let encrypted = self.group.encrypt_payload(header, &bytes).unwrap();
        assert_eq!(self.group.decrypt_payload(&encrypted).unwrap(), bytes);
        payload.entry.encrypted_response = Some(Box::new(encrypted.to_envelope().unwrap()));
        event.payload.insert(
            "entry".to_owned(),
            serde_json::to_value(payload.entry).unwrap(),
        );
        let event = human_profile::sign_fixture_event(event).unwrap();
        assert_eq!(
            EventContentMaterial::outer_event_for(&event).unwrap(),
            outer
        );
        ordinary_realm::source_request(pool, ordinary_realm::request_for_event(previous, event, at))
            .await
    }
}

#[tokio::test]
async fn rsvp_current_accepts_encrypted_entry_and_rejects_without_partial_commit() {
    ordinary_realm::case_future(run_rsvp_current).await;
}

async fn run_rsvp_current() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let station_did = human_profile::station_did(&station());
    let principal = PcrGenesisFixture::new_for_label(station_did.clone(), "rsvp-responder");
    let account = human_profile::admit(&pool, &station(), "rsvp-responder").await;
    assert_eq!(principal.history.account, account);
    let discussion = ordinary_realm::open_discussion_unit(
        &pool,
        ordinary_realm::bootstrap_unit_for_account(
            "rsvp-current-encrypted",
            &account,
            &station_did,
        ),
    )
    .await;
    let author = discussion
        .head
        .authority_commit
        .event
        .actor_id
        .signing_principal_id()
        .clone();
    let realm_id = discussion.head.authority_commit.event.realm_id.clone();
    let at = discussion.head.authority_commit.commit.committed_at;
    let calendar = next_request(
        &discussion.head.authority_commit,
        arkret_wire::EventKind::StrandUpdate,
        &author,
        json!({
            "strand_id": discussion.strand_id,
            "patch": {
                "schema_refs": {"$op":"set", "value":["ak.schema.calendar_event.v1"]},
                "metadata.fields.calendar": {"$op":"set", "value":{
                    "start":"2026-06-22", "end":"2026-06-23", "timezone":"UTC",
                    "tzdb_version":"2025b", "all_day":true, "status":"confirmed"
                }}
            }
        }),
        at,
    );
    uow.commit_event(calendar.clone()).await.unwrap();
    let basis = &calendar.authority_commit.event.event_id;
    let responder = calendar.authority_commit.event.actor_id.clone();
    let grant = next_request(
        &calendar.authority_commit,
        arkret_wire::EventKind::CapabilityGrant,
        &author,
        json!({"grant": {
            "schema": "ak.schema.capability.v1",
            "realm_id": realm_id,
            "issuer_id": responder,
            "subject": responder,
            "actions": ["ak.rsvp.set"],
            "resources": [{"kind":"strand", "realm_id":realm_id, "strand_id":discussion.strand_id}],
            "issuer_authority_refs": [{
                "kind":"realm_root", "realm_id":realm_id,
                "authority_event_ref":root_event_ref(&pool, &realm_id).await,
                "authority_generation":"0"
            }],
            "issued_at": arkret_canonical::format_timestamp_canonical(at)
        }}),
        at,
    );
    uow.commit_event(grant.clone()).await.unwrap();
    let plaintext_payload = response(&discussion.strand_id, basis, None, RsvpStatus::Accepted);
    let plaintext = next_request(
        &grant.authority_commit,
        EventKind::RsvpSet,
        &author,
        serde_json::to_value(&plaintext_payload).unwrap(),
        at,
    );
    let before_activation = realm_counts(&pool, &realm_id).await;
    let error = uow.commit_event(plaintext).await.unwrap_err().to_string();
    assert!(error.contains("unsupported_feature"), "{error}");
    assert_eq!(current(&pool, &realm_id).await, None);
    assert_eq!(realm_counts(&pool, &realm_id).await, before_activation);

    let mls = mls_public_fixture::MlsFixture::new(pool.clone(), &grant.authority_commit);
    let genesis = mls.with_installation(
        next_request(
            &grant.authority_commit,
            EventKind::MlsGenesis,
            &author,
            mls.genesis_payload(&realm_id, at),
            at,
        ),
        None,
        0,
    );
    uow.commit_event(genesis.clone()).await.unwrap();
    let group_state_ref = genesis.authority_commit.event.event_id.clone();
    let group = mls.accepted_private_group(&group_state_ref).await;
    let backup = Box::pin(human_content_backup::publish_epoch(
        &pool,
        &principal,
        &group,
        &group_state_ref,
    ))
    .await;
    let at = backup.created_at.max(at);
    let mut sender = RsvpSender {
        group,
        backup,
        group_state_ref,
    };
    let first = sender
        .encrypted_request(
            &pool,
            &genesis.authority_commit,
            plaintext_payload.clone(),
            at,
        )
        .await;
    assert!(
        uow.commit_event(first.clone())
            .await
            .unwrap()
            .event_inserted
    );
    let first_current = current(&pool, &realm_id).await.unwrap();
    assert_eq!(first_current.event_ref, discussion.strand_id.as_str());
    assert_eq!(first_current.occurrence, Value::Null);
    assert_eq!(
        first_current.responder_actor_id,
        serde_json::to_value(&first.authority_commit.event.actor_id).unwrap()
    );
    assert_eq!(
        first_current.value,
        first.authority_commit.event.payload["entry"]
    );
    assert_eq!(
        first_current.current_commit_id,
        first.authority_commit.commit.commit_id.as_str()
    );

    let second = sender
        .encrypted_request(
            &pool,
            &first.authority_commit,
            response(&discussion.strand_id, basis, None, RsvpStatus::Declined),
            at,
        )
        .await;
    assert_ne!(
        first.authority_commit.event.payload["entry"],
        second.authority_commit.event.payload["entry"]
    );
    assert!(
        uow.commit_event(second.clone())
            .await
            .unwrap()
            .event_inserted
    );
    let settled = current(&pool, &realm_id).await.unwrap();
    assert_eq!(
        settled.value,
        second.authority_commit.event.payload["entry"]
    );
    assert_eq!(
        settled.current_commit_id,
        second.authority_commit.commit.commit_id.as_str()
    );
    assert!(settled.current_stream_position > first_current.current_stream_position);
    let snapshot = PgAuthorityCommitStore { pool: pool.clone() }
        .realm_state_snapshot_material_for_account(
            &realm_id,
            responder
                .as_account_id()
                .expect("RSVP responder is an Account"),
        )
        .await
        .unwrap()
        .expect("joined responder sees the complete RSVP current");
    assert!(snapshot.current_state_entries.iter().any(|entry| matches!(
        entry,
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::Rsvp {
                event_ref,
                occurrence: None,
                responder_actor_id,
            },
            source_stream_ref,
            revision,
            value,
        } if event_ref == &discussion.strand_id
            && responder_actor_id == &responder
            && source_stream_ref == &second.authority_commit.commit.stream_ref
            && revision.commit_id == second.authority_commit.commit.commit_id
            && value == &second.authority_commit.event.payload["entry"]
    )));
    let counts = realm_counts(&pool, &realm_id).await;
    assert!(
        !uow.commit_event(second.clone())
            .await
            .unwrap()
            .event_inserted
    );
    assert_eq!(realm_counts(&pool, &realm_id).await, counts);
    assert_eq!(current(&pool, &realm_id).await, Some(settled.clone()));

    let plaintext = next_request(
        &second.authority_commit,
        EventKind::RsvpSet,
        &author,
        serde_json::to_value(&plaintext_payload).unwrap(),
        at,
    );
    let wrong_basis = sender
        .encrypted_request(
            &pool,
            &second.authority_commit,
            response(
                &discussion.strand_id,
                &discussion.head.authority_commit.event.event_id,
                None,
                RsvpStatus::Tentative,
            ),
            at,
        )
        .await;
    let invalid_occurrence = sender
        .encrypted_request(
            &pool,
            &second.authority_commit,
            response(
                &discussion.strand_id,
                basis,
                Some("2026-02-30"),
                RsvpStatus::Tentative,
            ),
            at,
        )
        .await;
    let unknown_target = sender
        .encrypted_request(
            &pool,
            &second.authority_commit,
            response(
                &StrandId::from_event_id(&second.authority_commit.event.event_id),
                basis,
                None,
                RsvpStatus::Tentative,
            ),
            at,
        )
        .await;
    let outsider = human_profile::admit(&pool, &station(), "rsvp-outsider").await;
    let unauthorized = ordinary_realm::source_request(
        &pool,
        next_request_for_actor(
            &second.authority_commit,
            EventKind::RsvpSet,
            arkret_wire::ActorId::account(outsider),
            serde_json::to_value(&plaintext_payload).unwrap(),
            at,
        ),
    )
    .await;
    for (request, reason) in [
        (plaintext, "mls_activation_required"),
        (wrong_basis, "basis"),
        (invalid_occurrence, "occurrence"),
        (unknown_target, "capability_denied"),
        (unauthorized, "capability_denied"),
    ] {
        let error = uow.commit_event(request).await.unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
        assert_eq!(current(&pool, &realm_id).await, Some(settled.clone()));
        assert_eq!(realm_counts(&pool, &realm_id).await, counts);
    }
}

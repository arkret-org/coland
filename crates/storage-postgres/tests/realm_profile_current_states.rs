//! Realm profile replacement and its revision share the Event transaction.

use coland_storage::EventCommitUnitOfWork;
use coland_storage::authority_ports::*;
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork};
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel_async::RunQueryDsl;
use ordinary_realm::{next_request, open_discussion};
use serde_json::{Value, json};

#[derive(diesel::QueryableByName, Debug, PartialEq)]
struct Current {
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

async fn family_current(
    pool: &coland_storage_postgres::PgPool,
    realm: &arkret_wire::RealmId,
    family: &str,
) -> Current {
    if family == "read_receipt_policy" {
        let mut conn = pool.get().await.unwrap();
        return diesel::sql_query("SELECT current_commit_id,current_stream_position,value->'read_receipt_policy' AS value FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family='realm_settings'")
            .bind::<Text,_>(realm.as_str()).get_result(&mut conn).await.unwrap();
    }
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query(
        "SELECT current_commit_id,current_stream_position,value \
         FROM realm_bootstrap_current_states WHERE realm_id=$1 AND state_family=$2",
    )
    .bind::<Text, _>(realm.as_str())
    .bind::<Text, _>(family)
    .get_result(&mut conn)
    .await
    .unwrap()
}

async fn current(pool: &coland_storage_postgres::PgPool, realm: &arkret_wire::RealmId) -> Current {
    family_current(pool, realm, "realm_profile").await
}

async fn commits(pool: &coland_storage_postgres::PgPool, realm: &arkret_wire::RealmId) -> i64 {
    let mut conn = pool.get().await.unwrap();
    diesel::sql_query("SELECT COUNT(*) AS count FROM stream_commits WHERE realm_id=$1")
        .bind::<Text, _>(realm.as_str())
        .get_result::<Count>(&mut conn)
        .await
        .unwrap()
        .count
}

#[tokio::test]
async fn profile_replacement_unset_replay_and_denial_share_the_pg_cut() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = open_discussion(&pool, "realm-profile-current").await;
    let realm = discussion.realm_id();
    let mut head = discussion.head.authority_commit;
    let founder = head.event.actor_id.signing_principal_id().unwrap().clone();
    let initial_commit = current(&pool, &realm).await.current_commit_id;
    let mut expected_commit_id = initial_commit.clone();
    for profile in [
        json!({"schema":"ak.schema.realm_profile.v1","title":"Updated","summary":"Summary"}),
        json!({"schema":"ak.schema.realm_profile.v1","title":"Cleared"}),
    ] {
        let payload = json!({
            "expected_commit_id": expected_commit_id,
            "profile": profile,
        });
        let request = next_request(
            &head,
            arkret_wire::EventKind::RealmProfile,
            &founder,
            payload,
            head.commit.committed_at,
        );
        let request = Box::pin(ordinary_realm::source_request(&pool, request)).await;
        assert!(
            uow.commit_event(request.clone())
                .await
                .unwrap()
                .event_inserted
        );
        let row = current(&pool, &realm).await;
        assert_eq!(row.value, profile);
        assert_eq!(
            row.current_commit_id,
            request.authority_commit.commit.commit_id.as_str()
        );
        assert_eq!(
            row.current_stream_position,
            request.authority_commit.commit.stream_position as i64
        );
        let count = commits(&pool, &realm).await;
        assert!(
            !uow.commit_event(request.clone())
                .await
                .unwrap()
                .event_inserted
        );
        assert_eq!(current(&pool, &realm).await, row);
        assert_eq!(commits(&pool, &realm).await, count);
        expected_commit_id = row.current_commit_id;
        head = request.authority_commit;
    }
    let before = current(&pool, &realm).await;
    let count = commits(&pool, &realm).await;
    let stale = next_request(
        &head,
        arkret_wire::EventKind::RealmProfile,
        &founder,
        json!({
            "expected_commit_id": initial_commit,
            "profile": {"schema":"ak.schema.realm_profile.v1","title":"Stale"}
        }),
        head.commit.committed_at,
    );
    let stale = Box::pin(ordinary_realm::source_request(&pool, stale)).await;
    assert_eq!(
        uow.commit_event(stale).await.unwrap_err().conflict_code(),
        Some(coland_storage::ConflictCode::CommitRevisionMismatch)
    );
    assert_eq!(current(&pool, &realm).await, before);
    assert_eq!(commits(&pool, &realm).await, count);
    let outsider = Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "profile-outsider",
    ))
    .await;
    let denied = next_request(
        &head,
        arkret_wire::EventKind::RealmProfile,
        &outsider.principal_id,
        json!({
            "expected_commit_id": before.current_commit_id,
            "profile": {"schema":"ak.schema.realm_profile.v1","title":"Denied"}
        }),
        head.commit.committed_at,
    );
    let denied = Box::pin(ordinary_realm::source_request(&pool, denied)).await;
    assert!(uow.commit_event(denied).await.is_err());
    assert_eq!(current(&pool, &realm).await, before);
    assert_eq!(commits(&pool, &realm).await, count);
}

#[tokio::test]
async fn read_receipt_policy_replacement_snapshot_replay_and_denial_share_the_pg_cut() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let discussion = open_discussion(&pool, "read-receipt-policy-current").await;
    let realm = discussion.realm_id();
    let mut head = discussion.head.authority_commit;
    let founder = head.event.actor_id.signing_principal_id().unwrap().clone();
    for payload in [
        json!({"disclosure":"required","visibility":"private"}),
        json!({"disclosure":"disabled"}),
    ] {
        let request = next_request(
            &head,
            arkret_wire::EventKind::RealmSettingsUpdate,
            &founder,
            ordinary_realm::settings_update(&head, "read_receipt_policy", payload.clone()),
            head.commit.committed_at,
        );
        let request = Box::pin(ordinary_realm::source_request(&pool, request)).await;
        assert!(
            uow.commit_event(request.clone())
                .await
                .unwrap()
                .event_inserted
        );
        let row = family_current(&pool, &realm, "read_receipt_policy").await;
        assert_eq!(row.value, payload);
        assert_eq!(
            row.current_commit_id,
            request.authority_commit.commit.commit_id.as_str()
        );
        assert_eq!(
            row.current_stream_position,
            request.authority_commit.commit.stream_position as i64
        );
        let snapshot = PgAuthorityCommitStore { pool: pool.clone() }
            .realm_state_snapshot_material_for_account(
                &realm,
                request
                    .authority_commit
                    .event
                    .actor_id
                    .as_account_id()
                    .unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let policies = snapshot
            .current_state_entries
            .iter()
            .filter(|entry| {
                matches!(
                    entry,
                    arkret_wire::CurrentState::Value {
                        selector: arkret_wire::CurrentSelector::RealmSettings,
                        ..
                    }
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(policies.len(), 1);
        assert!(
            matches!(policies[0], arkret_wire::CurrentState::Value {revision,value,..}
            if revision.commit_id == request.authority_commit.commit.commit_id && revision.stream_position == request.authority_commit.commit.stream_position && value["read_receipt_policy"] == payload)
        );
        let count = commits(&pool, &realm).await;
        assert!(
            !uow.commit_event(request.clone())
                .await
                .unwrap()
                .event_inserted
        );
        assert_eq!(
            family_current(&pool, &realm, "read_receipt_policy").await,
            row
        );
        assert_eq!(commits(&pool, &realm).await, count);
        head = request.authority_commit;
    }
    let before = family_current(&pool, &realm, "read_receipt_policy").await;
    let count = commits(&pool, &realm).await;
    let outsider = Box::pin(ordinary_realm::human_profile::admit(
        &pool,
        &ordinary_realm::station(),
        "receipt-policy-outsider",
    ))
    .await;
    for (actor, payload) in [
        (outsider.principal_id, json!({"disclosure":"optional"})),
        (founder.clone(), json!({})),
        (founder.clone(), json!({"disclosure":"sometimes"})),
        (founder.clone(), json!({"visibility":"anonymous"})),
        (
            founder.clone(),
            json!({"disclosure":"optional","visibility":null}),
        ),
        (
            founder.clone(),
            json!({"visibility":"members","scope_overrides_allowed":null}),
        ),
        (
            founder,
            json!({"disclosure":"optional","child_privacy_tightening_against_required":true}),
        ),
    ] {
        let request = next_request(
            &head,
            arkret_wire::EventKind::RealmSettingsUpdate,
            &actor,
            ordinary_realm::settings_update(&head, "read_receipt_policy", payload),
            head.commit.committed_at,
        );
        let request = Box::pin(ordinary_realm::source_request(&pool, request)).await;
        let event_id = request.authority_commit.event.event_id.clone();
        assert!(uow.commit_event(request).await.is_err());
        assert!(
            PgAuthorityCommitStore { pool: pool.clone() }
                .committed_event(&event_id)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            family_current(&pool, &realm, "read_receipt_policy").await,
            before
        );
        assert_eq!(commits(&pool, &realm).await, count);
    }
}

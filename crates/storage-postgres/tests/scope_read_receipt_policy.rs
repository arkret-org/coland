//! Scope policy admission, independent replacements and zero-write refusals.

use arkret_wire::{CurrentSelector, CurrentState, EventKind, StreamRef};
use coland_storage::EventCommitUnitOfWork;
use coland_storage::authority_ports::*;
use coland_storage_postgres::test_database::TestDatabase;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork};
use diesel::sql_types::BigInt;
use diesel_async::RunQueryDsl;
use serde_json::json;

#[derive(diesel::QueryableByName, PartialEq, Debug)]
struct Counts {
    #[diesel(sql_type=BigInt)]
    events: i64,
    #[diesel(sql_type=BigInt)]
    commits: i64,
    #[diesel(sql_type=BigInt)]
    policies: i64,
}
async fn counts(pool: &coland_storage_postgres::PgPool) -> Counts {
    diesel::sql_query("SELECT (SELECT count(*) FROM canonical_events) AS events,(SELECT count(*) FROM stream_commits) AS commits,(SELECT count(*) FROM realm_bootstrap_current_states WHERE state_family='realm_settings') AS policies")
        .get_result(&mut *pool.get().await.unwrap()).await.unwrap()
}
#[tokio::test]
async fn each_realm_replaces_one_policy_and_rejects_invalid_writes_atomically() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let first = ordinary_realm::open_discussion(&pool, &uuid::Uuid::now_v7().to_string()).await;
    let other = ordinary_realm::open_discussion(&pool, &uuid::Uuid::now_v7().to_string()).await;
    let mut heads = [first.head.authority_commit, other.head.authority_commit];
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    for (i, disclosure) in [(0, "required"), (1, "disabled"), (0, "optional")] {
        let head = &heads[i];
        let request = ordinary_realm::next_request_for_actor(
            head,
            EventKind::RealmSettingsUpdate,
            head.event.actor_id.clone(),
            ordinary_realm::settings_update(
                head,
                "read_receipt_policy",
                json!({"disclosure":disclosure}),
            ),
            head.commit.committed_at,
        );
        let request = ordinary_realm::source_request(&pool, request).await;
        uow.commit_event(request.clone()).await.unwrap();
        heads[i] = request.authority_commit;
    }
    for (head, disclosure) in heads.iter().zip(["optional", "disabled"]) {
        let realm = &head.event.require_realm_id().expect("Realm fixture");
        let snapshot = store
            .realm_state_snapshot_material_for_account(
                realm,
                head.event.actor_id.as_account_id().unwrap(),
            )
            .await
            .unwrap()
            .unwrap();
        let policies: Vec<_> = snapshot
            .current_state_entries
            .iter()
            .filter_map(|row| match row {
                CurrentState::Value {
                    selector: CurrentSelector::RealmSettings,
                    revision,
                    value,
                } => Some((revision, value)),
                _ => None,
            })
            .collect();
        assert_eq!(policies.len(), 1);
        let (revision, value) = policies[0];
        assert_eq!(revision.commit_id, head.commit.commit_id);
        assert_eq!(
            value["read_receipt_policy"],
            json!({"disclosure":disclosure})
        );
    }
    let head = &heads[0];
    let candidate = |payload| {
        ordinary_realm::next_request_for_actor(
            head,
            EventKind::RealmSettingsUpdate,
            head.event.actor_id.clone(),
            ordinary_realm::settings_update(head, "read_receipt_policy", payload),
            head.commit.committed_at,
        )
    };
    let mut wrong = candidate(json!({"disclosure":"required"}));
    wrong.authority_commit.commit.stream_ref = StreamRef::Realm {
        realm_id: heads[1].event.require_realm_id().expect("Realm fixture"),
    };
    ordinary_realm::seal_final_commit(&mut wrong.authority_commit.commit);
    for invalid in [
        wrong,
        candidate(json!({})),
        candidate(json!({"disclosure":null})),
        candidate(json!({"disclosure":"optional","scope_overrides":{}})),
    ] {
        let before = counts(&pool).await;
        assert!(uow.commit_event(invalid).await.is_err());
        assert_eq!(counts(&pool).await, before);
    }
}

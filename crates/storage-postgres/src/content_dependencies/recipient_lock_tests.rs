//! Real PostgreSQL lock ordering and refusal checks. These structural fixtures
//! do not claim native root admission or continuing recipient qualification.

use diesel::sql_types::{Bool, Integer};
use diesel_async::AsyncConnection;

use super::*;

#[derive(QueryableByName)]
struct Flag {
    #[diesel(sql_type = Bool)]
    value: bool,
}

#[derive(QueryableByName)]
struct Backend {
    #[diesel(sql_type = Integer)]
    value: i32,
}

fn account_packet() -> KeyBackup {
    let sample: Value = serde_json::from_str(include_str!(
        "../../../../../arkret/spec/v1/artifacts/fixtures/content-history-fixture.json"
    ))
    .unwrap();
    serde_json::from_value(sample["root_backup"]["envelope"].clone()).unwrap()
}

async fn try_lock(conn: &mut AsyncPgConnection, key: &str) -> bool {
    sql_query("SELECT pg_try_advisory_xact_lock(hashtextextended($1,0)) AS value")
        .bind::<Text, _>(key)
        .get_result::<Flag>(&mut *conn)
        .await
        .unwrap()
        .value
}

async fn database_state(conn: &mut AsyncPgConnection) -> BTreeMap<String, Value> {
    #[derive(QueryableByName)]
    struct Name {
        #[diesel(sql_type = Text)]
        value: String,
    }
    #[derive(QueryableByName)]
    struct Data {
        #[diesel(sql_type = Jsonb)]
        value: Value,
    }
    let names = sql_query(
        "SELECT tablename AS value FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .load::<Name>(&mut *conn)
    .await
    .unwrap();
    let mut state = BTreeMap::new();
    for name in names {
        let table = name.value.replace('"', "\"\"");
        let row = sql_query(format!("SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text),'[]'::jsonb) AS value FROM public.\"{table}\" t"))
            .get_result::<Data>(&mut *conn).await.unwrap();
        state.insert(name.value, row.value);
    }
    let sequences = sql_query("SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.sequencename),'[]'::jsonb) AS value FROM pg_sequences s WHERE schemaname='public'")
        .get_result::<Data>(&mut *conn).await.unwrap();
    state.insert("__public_sequences".into(), sequences.value);
    state
}

#[tokio::test]
async fn non_account_custody_is_refused_without_writes() {
    let database = crate::test_database::TestDatabase::lease().await;
    let mut conn = database.pool().get().await.unwrap();
    let before = database_state(&mut conn).await;
    let mut packet = account_packet();
    let event = arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [8; 32]);
    for actor in [
        arkret_wire::ActorId::realm(arkret_wire::RealmActorId::from_creation(
            arkret_wire::RealmId::from_event_id(&event),
            &event,
        )),
        arkret_wire::ActorId::service("ak:did_core:web:service.example".parse().unwrap()),
    ] {
        packet.actor_id = actor;
        assert!(
            guard_delete_in_connection(&mut conn, &packet)
                .await
                .unwrap_err()
                .into_persistence()
                .to_string()
                .contains("Account custodian")
        );
    }
    assert_eq!(database_state(&mut conn).await, before);
}

#[tokio::test]
async fn root_deletion_locks_account_policy_before_series() {
    let database = crate::test_database::TestDatabase::lease().await;
    let mut observer = database.pool().get().await.unwrap();
    let mut worker = database.pool().get().await.unwrap();
    let before = database_state(&mut observer).await;
    let packet = account_packet();
    let account_actor = packet.actor_id.clone();
    let account = account_actor.as_account_id().unwrap().clone();
    let account_series_key = format!("key-backup-series:{account_actor}");
    let policy_key = format!(
        "recovery-policy:{}",
        arkret_canonical::canonical_json_string(&account).unwrap()
    );
    let worker_pid = sql_query("SELECT pg_backend_pid() AS value")
        .get_result::<Backend>(&mut *worker)
        .await
        .unwrap()
        .value;
    sql_query("BEGIN").execute(&mut *observer).await.unwrap();
    assert!(try_lock(&mut observer, &account_series_key).await);
    let pending = tokio::spawn(async move {
        worker
            .transaction::<_, PgTransactionError, _>(async |conn| {
                guard_delete_in_connection(conn, &packet).await
            })
            .await
            .map_err(PgTransactionError::into_persistence)
            .unwrap_err()
    });
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let blocked = sql_query("SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND locktype='advisory' AND NOT granted) AS value")
                .bind::<Integer,_>(worker_pid).get_result::<Flag>(&mut *observer).await.unwrap().value;
            if blocked {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(
        !try_lock(&mut observer, &policy_key).await,
        "the worker must already hold the Account policy lock"
    );
    sql_query("COMMIT").execute(&mut *observer).await.unwrap();
    let _missing_packet = pending.await.unwrap();
    assert_eq!(database_state(&mut observer).await, before);
}

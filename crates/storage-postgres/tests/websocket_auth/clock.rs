use std::time::Duration;

use arkret_canonical::Timestamp;
use coland_storage::SessionStore;
use coland_storage_postgres::{Db, PgSessionStore};
use diesel::sql_types::Text;
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};

use super::clock_support::{observe_wait, run_in_new_process};
use super::*;

#[tokio::test]
async fn challenge_crossing_shorter_deadline_while_row_locked_rolls_back_both_writes() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let owner = PgWebsocketAuthStore { pool: pool.clone() };
    let competing = PgWebsocketAuthStore {
        pool: Db::for_existing_database(database.url(), Default::default())
            .unwrap()
            .pool,
    };
    let mut holder = pool.get().await.unwrap();
    let r = replay("blocked-proof");
    let mut c = challenge("blocked-connection", "short");
    let ttl = Duration::from_millis(1500);
    c.expires_at = c.issued_at + SignedDuration::from_millis(1500);
    owner.prepare_challenge(&c).await.unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    diesel::sql_query(
        "SELECT nonce FROM websocket_auth_challenges WHERE connection_nonce=$1 FOR UPDATE",
    )
    .bind::<Text, _>(&c.connection_nonce)
    .execute(&mut *holder)
    .await
    .unwrap();
    let (accepted, ()) = tokio::join!(
        competing.consume_challenge(&c.connection_nonce, &c.nonce, &r),
        async {
            observe_wait(&pool, &mut holder).await;
            assert!(r.challenge_started.elapsed() < ttl);
            tokio::time::sleep_until((r.challenge_started + ttl).into()).await;
            holder.batch_execute("COMMIT").await.unwrap();
        },
    );
    assert!(!accepted.unwrap());
    assert!(
        !owner
            .get_challenge(&c.connection_nonce, &c.nonce)
            .await
            .unwrap()
            .unwrap()
            .consumed
    );
    assert!(
        !owner
            .replay_ledger_contains(&r.cnf_jkt, &r.jti, &r.proof_context)
            .await
            .unwrap()
    );
    // The failed attempt did not reserve this jti.
    let fresh = challenge("fresh-connection", "fresh");
    owner.prepare_challenge(&fresh).await.unwrap();
    assert!(
        owner
            .consume_challenge(&fresh.connection_nonce, &fresh.nonce, &replay(&r.jti))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn dpop_proof_ages_out_while_waiting_for_the_other_replica() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let replica = PgSessionStore {
        pool: Db::for_existing_database(database.url(), Default::default())
            .unwrap()
            .pool,
    };
    let key = "clock-proof-wait";
    let mut holder = pool.get().await.unwrap();
    holder.batch_execute("BEGIN").await.unwrap();
    diesel::sql_query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind::<Text, _>(key)
        .execute(&mut *holder)
        .await
        .unwrap();
    let now = Timestamp::now();
    let iat = Timestamp::from_parts(now.as_second() - 29, 0).unwrap();
    let expiry = now + SignedDuration::from_secs(90);
    let (accepted, ()) = tokio::join!(replica.record_dpop_jti_replay(key, iat, expiry), async {
        observe_wait(&pool, &mut holder).await;
        let scenario = arkret_wire::ProtocolTimeToleranceScenario::Dpop;
        assert!(scenario.accepts_at(iat, Timestamp::now()));
        tokio::time::timeout(Duration::from_secs(3), async {
            while scenario.accepts_at(iat, Timestamp::now()) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        holder.batch_execute("COMMIT").await.unwrap();
    },);
    assert!(!accepted.unwrap());
    let local = PgSessionStore { pool };
    assert!(
        local
            .record_dpop_jti_replay(key, Timestamp::now(), expiry)
            .await
            .unwrap()
    );
    assert!(
        !replica
            .record_dpop_jti_replay(key, Timestamp::now(), expiry)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn new_owner_cannot_reuse_a_proof_from_a_stopped_process() {
    const NAME: &str = "clock::new_owner_cannot_reuse_a_proof_from_a_stopped_process";
    let used = replay("old-proof");
    if std::env::var("COLAND_CLOCK_CHILD").as_deref() == Ok(NAME) {
        let url: String = serde_json::from_reader(std::io::stdin()).unwrap();
        let owner = PgWebsocketAuthStore {
            pool: Db::for_existing_database(&url, Default::default())
                .unwrap()
                .pool,
        };
        let old = challenge("old-connection", "old-nonce");
        owner.prepare_challenge(&old).await.unwrap();
        assert!(
            owner
                .consume_challenge(&old.connection_nonce, &old.nonce, &used)
                .await
                .unwrap()
        );
        return;
    }
    let database = TestDatabase::lease().await;
    run_in_new_process(NAME, &database.url());
    let owner = PgWebsocketAuthStore {
        pool: database.pool(),
    };
    assert!(
        owner
            .replay_ledger_contains(&used.cnf_jkt, &used.jti, &used.proof_context)
            .await
            .unwrap()
    );
    let fresh = challenge("new-connection", "new-nonce");
    owner.prepare_challenge(&fresh).await.unwrap();
    let r = replay(&used.jti);
    assert!(
        !owner
            .consume_challenge(&fresh.connection_nonce, "old-nonce", &replay("wrong-slot"))
            .await
            .unwrap()
    );
    assert!(
        !owner
            .consume_challenge(&fresh.connection_nonce, &fresh.nonce, &r)
            .await
            .unwrap()
    );
    assert!(
        owner
            .consume_challenge(&fresh.connection_nonce, &fresh.nonce, &replay("new-proof"))
            .await
            .unwrap()
    );
}

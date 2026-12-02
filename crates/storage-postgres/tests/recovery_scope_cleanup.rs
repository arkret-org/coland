//! Stable I and delivery observations use independent lifetimes and natural keys.
use coland_storage_postgres::test_database::TestDatabase;
use diesel_async::SimpleAsyncConnection as _;

#[tokio::test]
async fn cleanup_intent_and_challenge_replays_preserve_each_original() {
    let database = TestDatabase::lease().await;
    let mut connection = database.pool().get().await.unwrap();
    connection
        .batch_execute(include_str!("recovery_scope_cleanup/intent.sql"))
        .await
        .unwrap();
}

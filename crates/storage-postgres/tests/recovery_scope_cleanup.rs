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

#[tokio::test]
async fn cleanup_result_uses_the_signed_retirement_state_or_the_winning_commit() {
    let database = TestDatabase::lease().await;
    let mut connection = database.pool().get().await.unwrap();
    connection
        .batch_execute(include_str!("recovery_scope_cleanup/result.sql"))
        .await
        .unwrap();
}

#[tokio::test]
async fn census_staging_is_isolated_and_released_as_a_unit() {
    let database = TestDatabase::lease().await;
    let mut connection = database.pool().get().await.unwrap();
    connection
        .batch_execute(include_str!("recovery_scope_cleanup/census.sql"))
        .await
        .unwrap();
}

//! Freeze compatibility with the initial registration ledger and its rollback.
use coland_storage_postgres::test_database::TestDatabase;
use diesel_async::SimpleAsyncConnection as _;

const UP: &str = include_str!("../migrations/20261216000012_push_registration_outcomes/up.sql");
const DOWN: &str = include_str!("../migrations/20261216000012_push_registration_outcomes/down.sql");

#[tokio::test]
async fn rollback_preserves_an_existing_registration_ledger() {
    let database = TestDatabase::lease().await;
    let mut connection = database.pool().get().await.unwrap();
    connection
        .batch_execute(&format!(
            r"
BEGIN;
{DOWN}
CREATE TABLE public.push_registration_outcomes (
    source_station_id text NOT NULL,
    registration_id text NOT NULL,
    client_input_digest text NOT NULL,
    push_target_id text NOT NULL,
    expires_at timestamp with time zone,
    PRIMARY KEY (source_station_id, registration_id)
);
INSERT INTO public.push_registration_outcomes VALUES ('source','registration','digest','target',NULL);
{UP}
{DOWN}
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM public.push_registration_outcomes
        WHERE source_station_id = 'source' AND registration_id = 'registration'
          AND client_input_digest = 'digest' AND push_target_id = 'target' AND expires_at IS NULL
    ) THEN
        RAISE EXCEPTION 'original registration outcome missing after rollback';
    END IF;
END $$;
ROLLBACK;"
        ))
        .await
        .unwrap();
}

#[tokio::test]
async fn upgrade_rejects_a_conflicting_registration_ledger() {
    let database = TestDatabase::lease().await;
    let mut connection = database.pool().get().await.unwrap();
    let error=connection.batch_execute(&format!(
       "BEGIN;\n{DOWN}\nCREATE TABLE public.push_registration_outcomes (other text PRIMARY KEY);\n{UP}"
    )).await.unwrap_err();
    connection.batch_execute("ROLLBACK").await.unwrap();
    assert!(
        error
            .to_string()
            .contains("incompatible pre-existing push_registration_outcomes")
    );
}

//! Run with cotest/scripts/run-native-rust-tests.py to provision loopback TLS.
#[path = "support/applet_authoring/mod.rs"]
#[allow(dead_code)]
mod applet_authoring;
#[path = "support/ordinary_realm.rs"]
#[allow(dead_code)]
mod ordinary_realm;

#[tokio::test]
async fn home_forwards_call_removal_projection_after_governance_handoff() {
    ordinary_realm::case_future(|| async {
        let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
        applet_authoring::call_capture_fixture::call_removal_after_handoff(database.pool()).await;
    })
    .await;
}

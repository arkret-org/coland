//! Accepted Agent provision and controller Account used by HTTP policy tests.
use coland_storage::{AuthorityCommitStore as _, EventCommitUnitOfWork as _};
use coland_storage_postgres::{PgAuthorityCommitStore, PgEventCommitUnitOfWork};
use coland_test_support::agent_origin::OriginFixture;

#[path = "../../../../storage-postgres/tests/support/ordinary_realm.rs"]
#[allow(
    dead_code,
    reason = "Only the signed bootstrap and membership helpers are used here."
)]
mod ordinary_realm;

use crate::state::AppState;

pub(super) async fn admitted_agent() -> (OriginFixture, AppState) {
    let (fixture, state) =
        Box::pin(crate::routing::identity::contact_federation::pg_contracts::fixture_and_state())
            .await;
    fixture.stage(&fixture.provision).await;
    fixture.admit_provision().await;
    let owner = &fixture.controller.history.account;
    let mut record = coland_services::identity::AgentPairingState::new(
        fixture.agent.principal_id.to_string(),
        owner.principal_id.to_string(),
        fixture.genesis.event.realm_id.to_string(),
        serde_json::from_value(
            fixture.provision.event.payload["controller_authorization_ref"].clone(),
        )
        .unwrap(),
        arkret_models_collaboration::agent_operations::AgentLifecycleState::Active,
        fixture.provision.commit.committed_at,
    );
    record.agent_slug = Some("summary".into());
    record.display_name = Some("Summary".into());
    record.controller_account_pk =
        Some(state.identities().account(owner).await.unwrap().unwrap().pk);
    state.agent_pairings().save_agent(record).await.unwrap();
    (fixture, state)
}

/// Establish the current controller and Agent membership generations used to read
/// grants in an ordinary Realm. Private selection and runtime authority remain
/// separate inputs to the participation validator.
pub(super) async fn joined_agent() -> (OriginFixture, AppState, arkret_wire::RealmId) {
    let (fixture, state) = Box::pin(admitted_agent()).await;
    fixture.stage(&fixture.genesis).await;
    fixture.admit_genesis().await.unwrap();
    fixture.publish_agent_binding().await;

    let owner = &fixture.controller.history;
    ordinary_realm::human_profile::register_fixture_signer(
        &owner.account,
        owner.device_verification_method.clone(),
        owner.founding_device_signing_seed,
    );
    let unit = ordinary_realm::bootstrap_unit_for_account(
        "agent-participation-policy",
        &owner.account,
        &fixture.station_did,
    );
    let unit = Box::pin(ordinary_realm::source_bootstrap(&fixture.pool, unit)).await;
    PgAuthorityCommitStore {
        pool: fixture.pool.clone(),
    }
    .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
    .await
    .unwrap();
    let joined_owner = unit
        .transactions
        .iter()
        .find(|tx| tx.event.kind == arkret_wire::EventKind::MemberState)
        .expect("bootstrap joins its controller");
    let head = unit.transactions.last().unwrap();
    let realm = head.event.realm_id.clone();
    let request = ordinary_realm::next_human_request_for_actor(
        head,
        arkret_wire::EventKind::MemberState,
        arkret_wire::ActorId::account(owner.account.clone()),
        serde_json::json!({
            "realm_id": realm,
            "member_id": arkret_wire::ActorId::account(fixture.agent.clone()),
            "membership": "join",
            "agent_controller_binding": {
                "controller_account_id": owner.account,
                "controller_membership_generation_ref": joined_owner.event.event_id,
            },
        }),
        head.commit.committed_at,
    );
    let request = Box::pin(ordinary_realm::source_request(&fixture.pool, request)).await;
    Box::pin(PgEventCommitUnitOfWork::new(fixture.pool.clone()).commit_event(request))
        .await
        .expect("accept the controller-authored Agent join");
    (fixture, state, realm)
}

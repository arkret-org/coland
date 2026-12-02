//! Accepted Agent provision and controller Account used by HTTP policy tests.
use coland_test_support::agent_origin::OriginFixture;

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

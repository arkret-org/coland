use coland_storage::authority_ports::*;

use super::{
    PendingHandshakeChecks, PgAuthorityCommitStore, RealmId, TestDatabase, accepted_controller,
    assert_no_general_pcr_snapshot, historical_control_source, ordinary_realm,
    pending_agent_handshake_reads, project_agent_change, provision_owned_agent, read,
    sidecar_agent,
};

pub(super) async fn run(checks: PendingHandshakeChecks) {
    use coland_storage::AgentControlAdmissionWrite;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let historical_station = historical_control_source::HistoricalControlStation::new(
        "sidecar-native-control",
        [83; 32],
    );
    let station_did = historical_station.did.clone();
    let principal = std::sync::Arc::new(accepted_controller(&pool, station_did.clone()).await);
    let controller = &principal.history.account;
    let realm = ordinary_realm::bootstrap_unit_for_account(
        "sidecar-agent-matrix",
        controller,
        &station_did,
    );
    let realm = ordinary_realm::source_bootstrap(&pool, realm).await;
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    store
        .admit_ordinary_realm_bootstrap_unit(&realm, realm.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = realm.transactions.last().unwrap();
    let (agent, genesis, provision_ref) = provision_owned_agent(&pool, &principal).await;
    let project_strand = Box::pin(ordinary_realm::sidecar_project_strand(
        &pool, parent, controller,
    ))
    .await;
    let source_strand =
        arkret_wire::StrandId::from_event_id(&project_strand.authority_commit.event.event_id);
    let create = Box::pin(ordinary_realm::sourced_private_create(
        &pool,
        &project_strand.authority_commit,
        controller,
    ))
    .await;
    let initial_attach = Box::pin(ordinary_realm::ensure_private_unit(
        &pool,
        &create,
        &source_strand,
    ))
    .await;
    let realm_id = &ordinary_realm::source_realm(&create);
    let sidecar = RealmId::from_event_id(&create.authority_commit.event.event_id);
    let no_key = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(no_key.desired_agents.is_empty());
    assert!(
        PgAuthorityCommitStore { pool: pool.clone() }
            .committed_event(&provision_ref)
            .await
            .unwrap()
            .is_some()
    );
    let (agent_did, key_commit) = authorize_first_runtime(
        &pool,
        &principal,
        &agent,
        &genesis,
        create.authority_commit.commit.committed_at,
    )
    .await;
    let not_joined = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert!(not_joined.desired_agents.is_empty());
    assert_eq!(not_joined.desired_agents, no_key.desired_agents);
    let join = project_agent_change(
        &pool,
        &project_strand.authority_commit,
        controller,
        &agent,
        Some(&parent.event.event_id),
        key_commit.committed_at,
    )
    .await;
    let owner_cut = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&owner_cut.controller_account_id, controller);
    assert_eq!(owner_cut.realm_id, sidecar);
    assert_eq!(
        owner_cut
            .desired_agents
            .iter()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>(),
        vec![&agent]
    );
    let enrolled = &join.authority_commit.event;
    assert!(matches!(
        store.committed_event_for_member(
            &enrolled.event_id, &arkret_wire::ActorId::account(controller.clone()), &controller.station_id,
        ).await.unwrap(),
        coland_storage::MemberCommittedEventRead::Read(view)
          if matches!(view.as_ref(), arkret_wire::CommittedEventView::Full(row) if &row.event == enrolled)
    ));
    Box::pin(pending_agent_handshake_reads(
        &pool,
        &principal,
        initial_attach,
        parent,
        &source_strand,
        &create.authority_commit.event.event_id,
        &agent,
        checks,
    ))
    .await;
    if matches!(checks, PendingHandshakeChecks::OwnerHistory) {
        return;
    }
    let delegation = genesis.event.event_id.to_string();
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    let renewed_at = key_commit.committed_at + jiff::SignedDuration::from_secs(2);
    let renewed_authorization = sidecar_agent::runtime_key_authorization(
        &agent_did,
        controller,
        &key_commit.commit_id,
        renewed_at,
    );
    assert_eq!(
        renewed_authorization["expected_control_commit_id"],
        serde_json::json!(key_commit.commit_id)
    );
    let renewal = sidecar_agent::agent_control_event(
        &principal.history,
        &agent,
        &genesis.event.require_realm_id().expect("Realm fixture"),
        &delegation,
        renewed_authorization,
        renewed_at,
    );
    let renewal_commit = sidecar_agent::station_successor(&key_commit, &renewal, &station_did, 2);
    historical_control_source::admit_control(
        &profiles,
        &pool,
        AgentControlAdmissionWrite {
            commit: coland_storage::AuthorityCommitTransaction {
                expected_authority: genesis.expected_authority.clone(),
                event: renewal,
                commit: renewal_commit.clone(),
                producer_signer_fact: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            },
            queued_at: renewal_commit.committed_at,
            agent_runtime_key_claim: None,
        },
    )
    .await
    .unwrap();
    let current_cut = read(&pool, realm_id, &sidecar, controller)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        current_cut
            .desired_agents
            .iter()
            .map(|entry| &entry.agent_account_id)
            .collect::<Vec<_>>(),
        vec![&agent]
    );
    let stale = arkret_wire::StreamScanRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm { realm_id: sidecar },
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 10,
    };
    assert!(matches!(
        store
            .scan_stream_for_account(&stale, &agent, &controller.station_id)
            .await
            .unwrap(),
        coland_storage::AccountStreamScan::NotAuthorized
    ));
    let controller_pcr = &principal.unit.transactions[0]
        .event
        .require_realm_id()
        .unwrap();
    assert_no_general_pcr_snapshot(
        store
            .realm_state_snapshot_material_for_account(controller_pcr, &agent)
            .await,
    );
    assert!(matches!(
        store
            .list_realm_streams_for_account(controller_pcr, &agent, &controller.station_id)
            .await
            .unwrap(),
        coland_storage::AccountRealmStreamList::NotVisible
    ));
}

pub(super) async fn authorize_first_runtime(
    pool: &coland_storage_postgres::PgPool,
    principal: &super::pcr_genesis::PcrGenesisFixture,
    agent: &arkret_wire::AccountId,
    genesis: &coland_storage::AuthorityCommitTransaction,
    not_before: arkret_canonical::Timestamp,
) -> (arkret_wire::Did, arkret_wire::StreamCommit) {
    use coland_storage::AgentControlAdmissionWrite;
    let controller = &principal.history.account;
    let original_genesis: arkret_models_kernel::events_payloads::realm::RealmCreatePayload =
        serde_json::from_value(serde_json::to_value(&genesis.event.payload).unwrap()).unwrap();
    let agent_did = original_genesis.object.initial_resolution.unwrap().did;
    let delegation = genesis.event.event_id.to_string();
    let key_at = genesis.commit.committed_at.max(not_before);
    let key_event = sidecar_agent::agent_control_event(
        &principal.history,
        agent,
        &genesis.event.require_realm_id().expect("Realm fixture"),
        &delegation,
        sidecar_agent::runtime_key_authorization(
            &agent_did,
            controller,
            &genesis.commit.commit_id,
            key_at,
        ),
        key_at,
    );
    let key_commit = sidecar_agent::station_successor(
        &genesis.commit,
        &key_event,
        &principal.history.station_did,
        (key_at - genesis.commit.committed_at).as_secs() + 1,
    );
    let profiles = coland_storage_postgres::PgActorProfileStore { pool: pool.clone() };
    historical_control_source::admit_control(
        &profiles,
        pool,
        AgentControlAdmissionWrite {
            commit: coland_storage::AuthorityCommitTransaction {
                expected_authority: genesis.expected_authority.clone(),
                event: key_event.clone(),
                commit: key_commit.clone(),
                producer_signer_fact: None,
                mls_state: None,
                welcomes: Vec::new(),
                recipient_queue_capacity: 0,
            },
            queued_at: key_commit.committed_at,
            agent_runtime_key_claim: Some(sidecar_agent::first_runtime_key_claim(
                agent,
                controller,
                &genesis.event.require_realm_id().expect("Realm fixture"),
                key_at,
            )),
        },
    )
    .await
    .unwrap();

    (agent_did, key_commit)
}

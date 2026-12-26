//! Bootstrap fixtures use the governor's original durable Genesis and signer.

use arkret_wire::{CommittedEventFullView, RealmId};
use coland_storage::authority_ports::*;
use coland_storage_postgres::{PgAuthorityCommitStore, PgPersistenceStore, PgPool};

pub async fn genesis_from_unit(
    governor_pool: &PgPool,
    unit: &coland_storage::OrdinaryRealmBootstrapCommitUnit,
) -> coland_storage::BootstrapGenesisOriginal {
    let realm = unit.transactions[0].event.require_realm_id().unwrap();
    genesis_original(
        &PgAuthorityCommitStore {
            pool: governor_pool.clone(),
        },
        &realm,
    )
    .await
}

pub async fn genesis_original(
    governor: &PgAuthorityCommitStore,
    realm: &RealmId,
) -> coland_storage::BootstrapGenesisOriginal {
    let source = governor
        .committed_event(&realm.event_id())
        .await
        .expect("read original bootstrap Genesis")
        .expect("bootstrap governor holds its original Genesis");
    let fact = governor
        .producer_signer_fact(&source.event, &source.commit)
        .await
        .expect("read original bootstrap producer fact");
    let original = CommittedEventFullView {
        event: source.event,
        commit: source.commit,
    };
    arkret_models_kernel::governance::realm_join_intake::validate_bootstrap_genesis_original(
        &original,
        fact.as_ref(),
    )
    .expect("fixture retains the exact original collaboration Genesis");
    let endpoint = if let Some(id) = fact.as_ref().and_then(|fact| fact.user_bundle_ref()) {
        let store = PgPersistenceStore::new(governor.pool.clone());
        Some(
            coland_storage::EndpointAuthorityStore::endpoint_auth_bundle_by_id(&store, id)
                .await
                .expect("governor must retain the original Genesis endpoint"),
        )
    } else {
        None
    };
    (original, fact, endpoint)
}

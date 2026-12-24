//! Test the accepted PCR revocation and its durable artifact fence.
use arkret_wire::{DetachedSignatureContext, DidUrl, EventKind, ScopeRef, StreamCommitId};
use coland_storage::authority_ports::*;
use coland_storage::{
    AuthorityCommitTransaction, DeviceRevocationGateSelector, SecurityTransactionStore,
};
use coland_storage_postgres::{PgAuthorityCommitStore, PgPool, PgSecurityTransactionStore};
use ed25519_dalek::SigningKey;
pub async fn accept_revoke(
    pool: &PgPool,
    source: &super::pcr_genesis::PcrGenesisFixture,
    target: &DeviceRevocationGateSelector,
    authorizer: &super::pcr_genesis::AcceptedDevice,
) {
    let account = &source.history.account;
    assert_eq!(&target.principal_id, &account.principal_id);
    assert_eq!(
        &authorizer.authorization.principal_id,
        &account.principal_id
    );
    assert_ne!(target.device_id, authorizer.authorization.device_id);
    let previous = source.history.commits.last().unwrap();
    let prior = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&previous.event_ref)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(prior.commit, *previous);
    let at = previous.committed_at + jiff::SignedDuration::from_secs(1);
    let device = arkret_wire::DeviceId::new(authorizer.authorization.device_id.clone()).unwrap();
    let mut event=arkret_wire::test_support::raw_event(EventKind::DeviceRevoke.as_str(),ScopeRef::Realm {realm_id:previous.require_realm_id().expect("Realm commit").clone().clone()},account.principal_id.clone(),account.station_id.clone(),
        serde_json::json!({"device_id":target.device_id,"revoked_by":device,"revoked_at":arkret_canonical::format_timestamp_canonical(at),"reason":"device_lost"})).unwrap();
    event.created_at = at;
    let revoke = super::device_authorization_history::sign_event(
        event,
        authorizer.verification_method.clone(),
        authorizer.signing_seed,
    );
    let mut covering = previous.clone();
    covering.stream_position += 1;
    covering.previous_commit_ref = Some(previous.commit_id.clone());
    covering.event_ref = revoke.event_id.clone();
    covering.committed_at = at;
    let identity =
        arkret_canonical::canonical::unsigned_value(&covering, &["commit_id", "signature"])
            .unwrap();
    covering.commit_id = StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    let unsigned = arkret_canonical::canonical::unsigned_value(&covering, &["signature"]).unwrap();
    covering.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        DetachedSignatureContext::StreamCommit,
        DidUrl::new(format!("{}#authority", source.history.station_did)).unwrap(),
        at,
        &SigningKey::from_bytes(&super::device_authorization_history::STATION_AUTHORITY_SEED),
    )
    .unwrap();
    let transactions = PgSecurityTransactionStore { pool: pool.clone() };
    transactions
        .commit_device_revoke(coland_storage::DeviceRevokeWrite {
            approval: coland_test_support::approve_device_revoke(account, &device, &revoke),
            commit: AuthorityCommitTransaction {
                expected_authority: source.unit.transactions[1].expected_authority.clone(),
                event: revoke.clone(),
                commit: covering.clone(),
                producer_signer_fact: None,
                mls_state: None,
                welcomes: vec![],
                recipient_queue_capacity: 0,
            },
            queued_at: at,
        })
        .await
        .unwrap();
    let accepted = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&revoke.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.event, revoke);
    assert_eq!(accepted.commit, covering);
}

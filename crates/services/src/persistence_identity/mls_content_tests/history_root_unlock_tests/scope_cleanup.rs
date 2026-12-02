//! The same native preparation and current Device protect cleanup reservation.
use arkret_models_crypto::{ContentRecoveryInventory, ContentRecoveryScopeCleanupRequestBody};
use coland_storage::RecoveryScopeCleanupReader::Human;
use coland_storage::{
    ConflictCode, HumanPcrHistoryReader, RecoveryScopeCleanupAdmission as Admission,
    SecurityTransactionStore,
};

pub(super) async fn exercise(
    episodes: &dyn SecurityTransactionStore,
    replacement: &HumanPcrHistoryReader,
    old: &HumanPcrHistoryReader,
    inventory: &ContentRecoveryInventory,
) {
    let entry = &inventory.entries[0];
    let mut request = ContentRecoveryScopeCleanupRequestBody {
        authorization_event_ref: inventory.authorization_event_ref.clone(),
        inventory_digest: arkret_crypto::content_history::recovery_inventory_digest(inventory)
            .unwrap(),
        effective_scope: entry.effective_scope.clone(),
        genesis_event_ref: entry.genesis_event_ref.clone(),
        nonce_base64url: arkret_canonical::base64url_encode([1u8; 32]),
        delivery_challenge_base64url: arkret_canonical::base64url_encode([2u8; 32]),
    };
    assert!(matches!(
        episodes
            .reserve_recovery_scope_cleanup(Human(old), &request, None)
            .await
            .unwrap(),
        Admission::NotFound
    ));
    let mut wrong = request.clone();
    wrong.inventory_digest =
        arkret_wire::Hash::new(arkret_canonical::sha256_digest(b"wrong inventory")).unwrap();
    assert!(matches!(
        episodes
            .reserve_recovery_scope_cleanup(Human(replacement), &wrong, None)
            .await
            .unwrap(),
        Admission::NotFound
    ));
    let Admission::Reserved(first) = episodes
        .reserve_recovery_scope_cleanup(Human(replacement), &request, None)
        .await
        .unwrap()
    else {
        panic!("current replacement failed to reserve the original inventory entry")
    };
    assert_eq!(first.replacement, inventory.replacement);
    assert_eq!(first.inventory_entry, *entry);
    assert!(first.predecessor_authorization_event_refs.is_empty());
    request.delivery_challenge_base64url = arkret_canonical::base64url_encode([3u8; 32]);
    let Admission::Reserved(retry) = episodes
        .reserve_recovery_scope_cleanup(Human(replacement), &request, None)
        .await
        .unwrap()
    else {
        panic!("fresh challenge failed to reuse the original intent")
    };
    assert_eq!(first.request_digest, retry.request_digest);
    request.nonce_base64url = arkret_canonical::base64url_encode([4u8; 32]);
    let error = episodes
        .reserve_recovery_scope_cleanup(Human(replacement), &request, None)
        .await
        .err()
        .expect("another nonce reused the entry");
    assert_eq!(error.conflict_code(), Some(ConflictCode::DuplicateConflict));
}

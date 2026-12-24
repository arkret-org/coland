//! Pair ownership is unique regardless of which consenting participant wins.
use coland_storage_postgres::test_database::TestDatabase;
use diesel_async::SimpleAsyncConnection as _;

#[tokio::test]
async fn pair_slot_fences_opposite_winners_within_the_same_trust_domain() {
    let database = TestDatabase::lease().await;
    let mut connection = database.pool().get().await.unwrap();
    connection.batch_execute(r"BEGIN;
    INSERT INTO direct_conversation_founding_slots VALUES('a','ak:trust_domain:alpha','same','b','d','r1','s','{}','[0,1,2,3,4]','[0,1,2,3,4]','k1',now());
    DO $checks$ BEGIN
      BEGIN
      INSERT INTO direct_conversation_founding_slots VALUES('b','ak:trust_domain:alpha','same','a','d','r2','s','{}','[0,1,2,3,4]','[0,1,2,3,4]','k2',now());
      RAISE EXCEPTION 'duplicate founding pair accepted';
      EXCEPTION WHEN unique_violation THEN NULL; END;
    END $checks$;
    INSERT INTO direct_conversation_founding_slots VALUES('b','ak:trust_domain:beta','same','a','d','r2','s','{}','[0,1,2,3,4]','[0,1,2,3,4]','k2',now());
    INSERT INTO direct_forward_admissions VALUES ('H','01930e72-4641-7d77-b065-5bada9f23cad','sha256:'||repeat('0',64),'r1');
    DO $checks$ BEGIN
      BEGIN
        INSERT INTO direct_forward_admissions VALUES ('H','01930e72-4641-7d77-b065-5bada9f23cad','sha256:'||repeat('1',64),'r2');
        RAISE EXCEPTION 'same source and key acquired two admission receipts';
      EXCEPTION WHEN unique_violation THEN NULL; END;
      BEGIN
        INSERT INTO direct_forward_admissions VALUES ('H2','01930e72-4641-7d77-b065-5bada9f23cad','sha256:'||repeat('2',64),'absent');
        RAISE EXCEPTION 'receipt accepted without a five-commit slot';
      EXCEPTION WHEN foreign_key_violation THEN NULL; END;
      ASSERT (SELECT count(*)=1 FROM direct_forward_admissions WHERE realm_id='r1');
    END $checks$;
    ROLLBACK;").await.unwrap();
}

#[tokio::test]
async fn first_canonical_forward_wins_and_altered_intent_cannot_overwrite_it() {
    use coland_storage::DirectForwardKey;
    use coland_storage::authority_ports::*;
    use coland_storage_postgres::PgAuthorityCommitStore;
    let db = TestDatabase::lease().await;
    let store = PgAuthorityCommitStore { pool: db.pool() };
    let mut intent = DirectForwardKey {
        peer: arkret_wire::DidCoreId::new("ak:did_core:web:governance.example").unwrap(),
        key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7()).unwrap(),
        digest: arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&"unit one").unwrap())
            .unwrap(),
    };
    let first = br#"{"attempt":1}"#;
    let second = br#"{"attempt":2}"#;
    assert!(
        store
            .direct_forward_intent(&intent, None)
            .await
            .unwrap()
            .is_none()
    );
    let (a, b) = tokio::join!(
        store.direct_forward_intent(&intent, Some(first)),
        store.direct_forward_intent(&intent, Some(second))
    );
    let winner = a.unwrap().unwrap();
    assert!(winner == first || winner == second);
    assert_eq!(b.unwrap().unwrap(), winner);
    let original = intent.digest.clone();
    intent.digest =
        arkret_wire::Hash::new(arkret_canonical::canonical_sha256(&"unit two").unwrap()).unwrap();
    let conflict = store
        .direct_forward_intent(&intent, Some(second))
        .await
        .unwrap_err();
    assert!(conflict.to_string().contains("duplicate_conflict"));
    intent.digest = original;
    assert_eq!(
        store
            .direct_forward_intent(&intent, None)
            .await
            .unwrap()
            .unwrap(),
        winner
    );
    assert!(
        store
            .direct_forward_replay(&intent)
            .await
            .unwrap()
            .is_none()
    );
}

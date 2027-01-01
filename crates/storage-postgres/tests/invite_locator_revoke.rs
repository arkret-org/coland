//! Owned-locator revocation across expiry, concurrency and adapter recreation.
use arkret_wire::{AccountId, DidCoreId};
use coland_storage::{InviteLocatorRecord, InviteLocatorStore};
use coland_storage_postgres::PgInviteLocatorStore;
use coland_storage_postgres::test_database::TestDatabase;
use diesel::sql_query;
use diesel::sql_types::Text;
use horme::RunQueryDsl;
use jiff::SignedDuration;

#[tokio::test]
async fn invite_revoke_is_owner_bound_idempotent_after_ttl_and_restart() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let store = PgInviteLocatorStore { pool: pool.clone() };
    let now = arkret_canonical::Timestamp::now();
    let owner = account("home");
    let foreign = account("foreign");
    seed_private_owner(&database, &owner).await;
    seed_private_owner(&database, &foreign).await;
    let record = InviteLocatorRecord {
        locator_id: format!("ak:invite_locator:{}", uuid::Uuid::now_v7()),
        token_digest: "sha256:owned-secret".into(),
        subject_id: owner.principal_id.to_string(),
        recipient_id: owner.station_id.to_string(),
        service_resolution: None,
        issued_at: now,
        expires_at: now + SignedDuration::from_secs(60),
        one_time_use: false,
        display_hint: None,
        revoked_at: None,
        consumed_at: None,
    };
    store.insert(&record, 16, now).await.unwrap();
    assert!(
        store
            .revoke(&foreign, &record.locator_id, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .revoke(&owner, "missing", now)
            .await
            .unwrap()
            .is_none()
    );
    let (one, two) = tokio::join!(
        store.revoke(&owner, &record.locator_id, now),
        store.revoke(
            &owner,
            &record.locator_id,
            now + SignedDuration::from_secs(1)
        )
    );
    let first = one.unwrap().unwrap().revoked_at.unwrap();
    assert_eq!(two.unwrap().unwrap().revoked_at, Some(first));
    assert!(
        store
            .pending_resolution(&record.token_digest, now)
            .await
            .unwrap()
            .is_none()
    );
    drop(store);
    let restarted = PgInviteLocatorStore {
        pool: database.pool(),
    };
    assert_eq!(
        restarted
            .revoke(
                &owner,
                &record.locator_id,
                now + SignedDuration::from_hours(1)
            )
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(first)
    );
    let mut consumed = record.clone();
    consumed.locator_id = format!("ak:invite_locator:{}", uuid::Uuid::now_v7());
    consumed.token_digest = "sha256:one-use-secret".into();
    consumed.one_time_use = true;
    restarted.insert(&consumed, 16, now).await.unwrap();
    let pending = restarted
        .pending_resolution(&consumed.token_digest, now)
        .await
        .unwrap()
        .unwrap();
    assert!(
        restarted
            .register_resolution(&pending, &digest("signed"), now)
            .await
            .unwrap()
    );
    assert!(
        restarted
            .pending_resolution(&consumed.token_digest, now)
            .await
            .unwrap()
            .is_none()
    );
    // Consumption ends scanning. With no bound delivery, revocation remains valid.
    assert!(
        restarted
            .revoke(&owner, &consumed.locator_id, now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        restarted
            .bind_delivery(
                &owner,
                &digest("signed"),
                &digest("intent"),
                coland_storage::InviteTransportAttempt {
                    key_digest: &digest("key"),
                    request_digest: &digest("body")
                },
                consumed.expires_at,
                now
            )
            .await
            .unwrap()
            .is_none()
    );
    let mut expired = record.clone();
    expired.locator_id = format!("ak:invite_locator:{}", uuid::Uuid::now_v7());
    expired.token_digest = "sha256:expired-secret".into();
    restarted.insert(&expired, 16, now).await.unwrap();
    assert!(
        restarted
            .revoke(
                &owner,
                &expired.locator_id,
                now + SignedDuration::from_hours(1)
            )
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
}

fn account(station: &str) -> AccountId {
    AccountId::new(
        DidCoreId::new("ak:did_core:web:locator-holder.example").unwrap(),
        DidCoreId::new(format!("ak:did_core:web:locator-{station}.example")).unwrap(),
    )
}

// Cache fixtures prove only storage ownership, not signed lifecycle authority.
async fn seed_private_owner(database: &TestDatabase, owner: &AccountId) {
    let pool = database.pool();
    let mut conn = pool.get().await.unwrap();
    sql_query("INSERT INTO accounts(principal_id,station_id,payload) VALUES($1,$2,'{}'::jsonb)")
        .bind::<Text, _>(owner.principal_id.as_str())
        .bind::<Text, _>(owner.station_id.as_str())
        .execute(&mut *conn)
        .await
        .unwrap();
}

#[tokio::test]
async fn locator_full_account_quota_and_late_terminal_writes_are_isolated() {
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let store = PgInviteLocatorStore { pool: pool.clone() };
    let home = account("home");
    let foreign = account("foreign");
    seed_private_owner(&database, &home).await;
    seed_private_owner(&database, &foreign).await;
    let now = arkret_canonical::Timestamp::now();
    let make_record = |owner: &AccountId, label: &str| InviteLocatorRecord {
        locator_id: format!("ak:invite_locator:{}", uuid::Uuid::now_v7()),
        token_digest: format!("sha256:{label}"),
        subject_id: owner.principal_id.to_string(),
        recipient_id: owner.station_id.to_string(),
        service_resolution: None,
        issued_at: now,
        expires_at: now + SignedDuration::from_mins(10),
        one_time_use: false,
        display_hint: Some(
            arkret_models_kernel::governance::invite_addressing::PrincipalLocatorDisplayHint {
                display_name_hint: Some(label.into()),
                avatar_blob_ref: None,
            },
        ),
        revoked_at: None,
        consumed_at: None,
    };
    let home_record = make_record(&home, "home-private");
    let foreign_record = make_record(&foreign, "foreign-private");
    assert_eq!(
        store.insert(&home_record, 1, now).await.unwrap(),
        coland_storage::InviteLocatorInsertOutcome::Inserted
    );
    assert_eq!(
        store.insert(&foreign_record, 1, now).await.unwrap(),
        coland_storage::InviteLocatorInsertOutcome::Inserted
    );
    assert!(
        store
            .revoke(&foreign, &home_record.locator_id, now)
            .await
            .unwrap()
            .is_none()
    );
    let mut conn = pool.get().await.unwrap();
    sql_query("WITH held AS MATERIALIZED(SELECT pk FROM accounts WHERE principal_id=$1 AND station_id=$2 FOR UPDATE) INSERT INTO account_lifecycle(account_pk,state,changed_at) SELECT pk,'erasure_pending',NOW() FROM held")
        .bind::<Text,_>(home.principal_id.as_str()).bind::<Text,_>(home.station_id.as_str()).execute(&mut *conn).await.unwrap();
    drop(conn);
    assert!(
        store
            .pending_resolution(&home_record.token_digest, now)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        store
            .revoke(&home, &home_record.locator_id, now)
            .await
            .unwrap_err()
            .conflict_code(),
        Some(coland_storage::ConflictCode::AccountErased)
    );
    assert_eq!(
        store
            .insert(&make_record(&home, "late-private"), 2, now)
            .await
            .unwrap_err()
            .conflict_code(),
        Some(coland_storage::ConflictCode::AccountErased)
    );
    assert!(
        store
            .pending_resolution(&foreign_record.token_digest, now)
            .await
            .unwrap()
            .is_some()
    );
}

fn digest(label: &str) -> arkret_wire::Hash {
    arkret_wire::Hash::new(arkret_canonical::sha256_digest(label)).unwrap()
}

#[tokio::test]
async fn only_the_winning_signed_locator_and_one_delivery_survive_concurrent_claims() {
    let db = TestDatabase::lease().await;
    let owner = account("home");
    seed_private_owner(&db, &owner).await;
    let store = PgInviteLocatorStore { pool: db.pool() };
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let make = |code: &str| InviteLocatorRecord {
        locator_id: format!("ak:invite_locator:{}", uuid::Uuid::now_v7()),
        token_digest: digest(code).to_string(),
        subject_id: owner.principal_id.to_string(),
        recipient_id: owner.station_id.to_string(),
        issued_at: now,
        expires_at: now + SignedDuration::from_mins(5),
        service_resolution: None,
        one_time_use: true,
        display_hint: None,
        consumed_at: None,
        revoked_at: None,
    };
    let a = make("one");
    let b = make("two");
    for original in [&a, &b] {
        store.insert(original, 16, now).await.unwrap();
    }
    let left = digest("signed-original-left");
    let right = digest("signed-original-right");
    let (first, second) = tokio::join!(
        store.register_resolution(&a, &left, now),
        store.register_resolution(&a, &right, now)
    );
    let (winner, loser) = match (first.unwrap(), second.unwrap()) {
        (true, false) => (left, right),
        (false, true) => (right, left),
        other => panic!("incorrect single-use race: {other:?}"),
    };
    let claim = async |reference: &arkret_wire::Hash, intent: &str, key: &str| {
        store
            .bind_delivery(
                &owner,
                reference,
                &digest(intent),
                coland_storage::InviteTransportAttempt {
                    key_digest: &digest(key),
                    request_digest: &digest("body"),
                },
                a.expires_at,
                now,
            )
            .await
    };
    assert!(claim(&loser, "x", "k").await.unwrap().is_none());
    assert!(claim(&digest("one"), "x", "k").await.unwrap().is_none());
    let (x, y) = tokio::join!(claim(&winner, "x", "kx"), claim(&winner, "y", "ky"));
    let (accepted, rejected, key) = match (x.unwrap(), y.unwrap()) {
        (Some(_), None) => ("x", "y", "kx"),
        (None, Some(_)) => ("y", "x", "ky"),
        other => panic!("incorrect delivery race: {other:?}"),
    };
    assert!(
        store
            .revoke(&owner, &a.locator_id, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(matches!(
        claim(&winner, rejected, key).await,
        Err(coland_storage::PersistenceError::Conflict(_))
    ));
    assert!(claim(&winner, rejected, "fresh").await.unwrap().is_none());
    assert!(matches!(
        store
            .bind_delivery(
                &owner,
                &winner,
                &digest(accepted),
                coland_storage::InviteTransportAttempt {
                    key_digest: &digest(key),
                    request_digest: &digest("changed-hints")
                },
                a.expires_at,
                now
            )
            .await,
        Err(coland_storage::PersistenceError::Conflict(_))
    ));
    assert!(claim(&winner, accepted, "retry").await.unwrap().is_some());
    let other = digest("different-code-same-holder");
    assert!(store.register_resolution(&b, &other, now).await.unwrap());
    assert!(matches!(
        claim(&other, "different", key).await,
        Err(coland_storage::PersistenceError::Conflict(_))
    ));
    assert!(
        claim(&other, "other-intent", "unique")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn issuance_replays_only_while_the_exact_credential_is_live() {
    use coland_storage::{InviteLocatorIssue, IssuedLocator};
    let db = TestDatabase::lease().await;
    let owner = account("home");
    seed_private_owner(&db, &owner).await;
    let store = PgInviteLocatorStore { pool: db.pool() };
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let proposal = |label: &str| InviteLocatorRecord {
        locator_id: format!("ak:invite_locator:{}", uuid::Uuid::now_v7()),
        token_digest: digest(label).to_string(),
        subject_id: owner.principal_id.to_string(),
        recipient_id: owner.station_id.to_string(),
        issued_at: now,
        expires_at: now + SignedDuration::from_mins(5),
        service_resolution: None,
        one_time_use: true,
        display_hint: None,
        consumed_at: None,
        revoked_at: None,
    };
    let original = proposal("first");
    let retry = proposal("uncommitted-retry");
    let key = digest("scope|key");
    let issue = async |candidate: &InviteLocatorRecord, request: &str, secret: &str| {
        store
            .issue_or_replay(InviteLocatorIssue {
                proposed: candidate,
                replacement: None,
                key_digest: key.as_str(),
                request_hash: digest(request).as_str(),
                token_ciphertext: secret,
                active_limit: 1,
            })
            .await
            .unwrap()
    };
    for result in [
        issue(&original, "body", "opaque-cipher-a").await,
        issue(&retry, "body", "opaque-cipher-b").await,
    ] {
        let IssuedLocator::Available(record, secret) = result else {
            panic!("unexpected rejection")
        };
        assert_eq!(*record, original);
        assert_eq!(secret, "opaque-cipher-a");
    }
    assert!(matches!(
        issue(&retry, "variant", "ignored").await,
        IssuedLocator::Conflict
    ));
    assert!(
        store
            .pending_resolution(&retry.token_digest, now)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .register_resolution(&original, &digest("signed-original"), now)
            .await
            .unwrap()
    );
    assert!(matches!(
        issue(&retry, "body", "ignored").await,
        IssuedLocator::Unavailable
    ));
    assert!(matches!(
        issue(&retry, "variant", "ignored").await,
        IssuedLocator::Conflict
    ));
}

#[tokio::test]
async fn manageable_page_rechecks_live_owner_expiry_and_first_binding_after_a_deleted_boundary() {
    use arkret_models_kernel::governance::invite_addressing::InviteLocatorListState::{
        Active, ConsumedRevocable,
    };
    use arkret_models_kernel::governance::invite_addressing::PrincipalLocatorDisplayHint;
    let db = TestDatabase::lease().await;
    let owner = account("home");
    let other = account("other");
    seed_private_owner(&db, &owner).await;
    seed_private_owner(&db, &other).await;
    let store = PgInviteLocatorStore { pool: db.pool() };
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let make = |id: u8, minutes: i64, single_use: bool| InviteLocatorRecord {
        locator_id: format!("ak:invite_locator:01964137-0000-7000-8000-{id:012}"),
        token_digest: digest(&format!("secret-{id}")).to_string(),
        subject_id: owner.principal_id.to_string(),
        recipient_id: owner.station_id.to_string(),
        service_resolution: None,
        issued_at: now - SignedDuration::from_mins(1),
        expires_at: now + SignedDuration::from_mins(minutes),
        one_time_use: single_use,
        display_hint: Some(PrincipalLocatorDisplayHint {
            display_name_hint: Some(format!("label-{id}")),
            avatar_blob_ref: None,
        }),
        revoked_at: None,
        consumed_at: None,
    };
    let boundary = make(2, 5, false);
    let consumed = make(3, 5, true);
    let reusable = make(1, 6, false);
    let expired = make(4, 0, false);
    let mut foreign = make(5, 1, false);
    foreign.recipient_id = other.station_id.to_string();
    for r in [&foreign, &expired, &reusable, &consumed, &boundary] {
        store.insert(r, 16, now).await.unwrap();
    }
    let signed = digest("one-use");
    assert!(
        store
            .register_resolution(&consumed, &signed, now)
            .await
            .unwrap()
    );
    assert!(
        store
            .register_resolution(&reusable, &digest("multi-use"), now)
            .await
            .unwrap()
    );
    let first = store.manageable_page(&owner, None, 1).await.unwrap();
    assert_eq!(first.len(), 2, "page plus a single visible lookahead");
    assert_eq!(first[0].locator_id.as_str(), boundary.locator_id);
    assert_eq!(first[0].state, Active);
    assert_eq!(first[1].locator_id.as_str(), consumed.locator_id);
    assert_eq!(first[1].state, ConsumedRevocable);
    assert_eq!(first[1].display_hint, consumed.display_hint);
    let encoded = serde_json::to_string(&first).unwrap();
    for forbidden in [
        "token",
        "digest",
        "reference",
        "delivery",
        "principal_id",
        "station_id",
        "service_resolution",
    ] {
        assert!(!encoded.contains(forbidden));
    }
    assert_eq!(
        store.manageable_page(&other, None, 64).await.unwrap().len(),
        1
    );
    let after = Some((first[0].expires_at, first[0].locator_id.as_str()));
    store
        .revoke(&owner, &boundary.locator_id, now)
        .await
        .unwrap()
        .unwrap();
    let earlier = make(6, 4, false);
    store.insert(&earlier, 16, now).await.unwrap();
    let page = store.manageable_page(&owner, after, 64).await.unwrap();
    assert_eq!(page.len(), 2);
    assert_eq!(page[0], first[1]);
    assert_eq!(page[1].state, Active);
    assert_eq!(page[1].locator_id.as_str(), reusable.locator_id);
    assert!(
        store
            .pending_resolution(&consumed.token_digest, now)
            .await
            .unwrap()
            .is_none()
    );
    let bind = async {
        store
            .bind_delivery(
                &owner,
                &signed,
                &digest("intent"),
                coland_storage::InviteTransportAttempt {
                    key_digest: &digest("key"),
                    request_digest: &digest("body"),
                },
                consumed.expires_at,
                now,
            )
            .await
            .unwrap()
    };
    let (bound, revoked) = tokio::join!(bind, store.revoke(&owner, &consumed.locator_id, now));
    assert_ne!(
        bound.is_some(),
        revoked.unwrap().is_some(),
        "exactly one operation wins"
    );
    let tail = store.manageable_page(&owner, after, 64).await.unwrap();
    assert_eq!(tail, vec![page[1].clone()]);
    let refreshed = store.manageable_page(&owner, None, 64).await.unwrap();
    assert_eq!(refreshed.len(), 2);
    assert_eq!(refreshed[0].locator_id.as_str(), earlier.locator_id);
}

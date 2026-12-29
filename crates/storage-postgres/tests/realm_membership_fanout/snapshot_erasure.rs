//! Storage contract. The test keys represent trusted authority and receiver
//! methods at this port, without exercising HTTP peer discovery.
use arkret_models_kernel::account_status::{
    UnsignedAccountStatusReceipt, UnsignedAccountStatusRecord,
};
use arkret_models_kernel::objects::account_status::AccountStatus;
use arkret_wire::{AccountId, ActorId, CurrentSelector, CurrentState, DidUrl};
use coland_storage::{AccountStatusReplicaAppend, SyncStoreRegistry as _};
use coland_storage_postgres::PgPersistenceStore;
use diesel_async::AsyncConnection as _;

use super::*;

async fn accept_terminal(source: &PgPool, receiver: &PgPool, subject: &AccountId) {
    #[derive(diesel::QueryableByName)]
    struct Origin {
        #[diesel(sql_type=Text)]
        realm_id: String,
    }
    let pcr = diesel::sql_query(
        "SELECT realm_id FROM pcr_genesis_units WHERE principal_id=$1 AND station_id=$2",
    )
    .bind::<Text, _>(subject.principal_id.as_str())
    .bind::<Text, _>(subject.station_id.as_str())
    .get_result::<Origin>(&mut *source.get().await.unwrap())
    .await
    .unwrap();
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let governor = ed25519_dalek::SigningKey::from_bytes(&[0x42; 32]);
    let member = ed25519_dalek::SigningKey::from_bytes(&[0x43; 32]);
    // The receiver admits the signed active genesis before the chained terminal.
    let mut previous = None;
    for (status_sequence, status) in [
        (1, AccountStatus::Active),
        (2, AccountStatus::ErasurePending),
    ] {
        let record = arkret_signatures::account_status::sign_account_status_record(
            UnsignedAccountStatusRecord {
                schema: arkret_wire::SchemaId::ACCOUNT_STATUS_RECORD_V1.into(),
                account_authority_id: subject.station_id.clone(),
                account_id: subject.clone(),
                principal_control_realm_id: pcr.realm_id.parse().unwrap(),
                binding_revision: 1,
                status_sequence,
                previous_account_status_record_id: previous,
                status,
                reason_code: None,
                reason: None,
                issued_at: at,
                expires_at: None,
            },
            DidUrl::new("did:web:ordinary-station.example#station-signing").unwrap(),
            &governor,
        )
        .unwrap();
        let receipt = arkret_signatures::account_status::sign_account_status_receipt(
            UnsignedAccountStatusReceipt {
                receipt_id: format!("ak:receipt:{}", uuid::Uuid::now_v7())
                    .parse()
                    .unwrap(),
                account_status_record_id: record.account_status_record_id.clone(),
                record_digest: record.signed_record_digest().unwrap(),
                account_authority_id: record.account_authority_id.clone(),
                account_id: subject.clone(),
                status_sequence,
                receiver_id: member_station(),
                accepted_at: at,
                verification_method: DidUrl::new("did:web:member-station.example#receiver")
                    .unwrap(),
            },
            &member,
        )
        .unwrap();
        let public =
            |key: &ed25519_dalek::SigningKey| arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: key.verifying_key().to_bytes().to_vec(),
            };
        arkret_signatures::account_status::verify_account_status_record(
            &record,
            &public(&governor),
        )
        .unwrap();
        arkret_signatures::account_status::verify_account_status_receipt(
            &receipt,
            &public(&member),
        )
        .unwrap();
        assert!(matches!(
            PgPersistenceStore::new(receiver.clone())
                .account_status_replicas()
                .append(&record, &receipt)
                .await
                .unwrap(),
            AccountStatusReplicaAppend::Accepted(_)
        ));
        previous = Some(record.account_status_record_id);
    }
}

async fn refused_without_writes(member: &PgAuthorityCommitStore, install: &ReplicaAnchorInstall) {
    let before = governance_gate_footprint(&member.pool).await;
    let denied = member.install_replica_anchor(install).await.unwrap_err();
    assert_eq!(denied.conflict_code(), Some(ConflictCode::AccountErased));
    assert!(before == governance_gate_footprint(&member.pool).await);
}

#[tokio::test]
async fn third_party_snapshot_subject_is_fenced_before_first_install_and_refresh() {
    heap_future(snapshot_subject_case).await;
}

async fn snapshot_subject_case() {
    let governor_db = TestDatabase::lease().await;
    let pool = governor_db.pool();
    let governor = PgAuthorityCommitStore { pool: pool.clone() };
    let unit = heap_future(|| admit(&pool, "snapshot-projection-guard", "public")).await;
    let realm = unit.transactions[0].event.require_realm_id().unwrap();
    let uow = PgEventCommitUnitOfWork::new(pool.clone());
    let station = ordinary_realm::station();
    let subject =
        heap_future(|| ordinary_realm::human_profile::admit(&pool, &station, "snapshot-subject"))
            .await;
    let actor = ActorId::account(subject.clone());
    let previous = unit.transactions.last().unwrap();
    let first = sourced(ordinary_realm::next_human_request_for_actor(
        previous,
        arkret_wire::EventKind::MemberState,
        actor.clone(),
        membership(&realm, &actor, "join"),
        previous.commit.committed_at,
    ));
    let first = heap_future(|| ordinary_realm::source_request(&pool, first)).await;
    heap_future(|| uow.commit_event(first.clone()))
        .await
        .unwrap();

    let reader = remote_member("snapshot-reader");
    let join = membership_request(&first.authority_commit, reader.clone(), &reader, "join");
    let join = heap_future(|| ordinary_realm::source_request(&pool, join)).await;
    heap_future(|| uow.commit_event(join.clone()))
        .await
        .unwrap();
    let opening = replica(&unit, &join, true);
    let material = governor
        .member_station_bootstrap_material(
            &realm,
            reader.as_account_id().unwrap(),
            &join.authority_commit.commit.commit_id,
        )
        .await
        .unwrap()
        .unwrap();
    let snapshot = snapshot_signer()(&material).unwrap();
    assert!(
        snapshot
            .current_state_entries
            .iter()
            .any(|entry| matches!(entry,
                CurrentState::Value { selector: CurrentSelector::MemberState { actor_id }, .. }
                if actor_id == &actor
            ))
    );
    let install = ReplicaAnchorInstall {
        realm_id: realm.clone(),
        genesis_original: coland_test_support::member_bootstrap::genesis_from_unit(&pool, &unit)
            .await,
        join_commit_id: join.authority_commit.commit.commit_id.clone(),
        governance_generation: snapshot.governance_generation,
        snapshot_head: snapshot.visible_stream_heads[0].clone(),
        visible_stream_heads: snapshot.visible_stream_heads.clone(),
        current_state_entries: snapshot.current_state_entries.clone(),
        verified_snapshot: snapshot,
    };
    assert_ne!(actor, install.genesis_original.0.event.actor_id);
    assert_ne!(actor, reader);

    // A receiver that only holds the opening join must not materialize a
    // different member from a previously signed Snapshot after erasure.
    {
        let db = TestDatabase::lease().await;
        let member = PgAuthorityCommitStore { pool: db.pool() };
        member.install_committed_replica(&opening).await.unwrap();
        accept_terminal(&pool, &member.pool, &subject).await;
        refused_without_writes(&member, &install).await;
        assert!(
            member
                .committed_event(&realm.event_id())
                .await
                .unwrap()
                .is_none()
        );
    }

    let db = TestDatabase::lease().await;
    let member = PgAuthorityCommitStore { pool: db.pool() };
    member.install_committed_replica(&opening).await.unwrap();
    let mut blocker = member.pool.get().await.unwrap();
    for same_station in [true, false] {
        let held_station = if same_station {
            subject.station_id.clone()
        } else {
            member_station()
        };
        blocker
            .transaction::<_, diesel::result::Error, _>(async |conn| {
                diesel::sql_query("SELECT pg_advisory_xact_lock(account_private_tuple_key($1,$2))")
                    .bind::<Text, _>(subject.principal_id.as_str())
                    .bind::<Text, _>(held_station.as_str())
                    .execute(&mut *conn)
                    .await?;
                let outcome = tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    member.install_replica_anchor(&install),
                )
                .await
                .expect("an eraser must not block the anchor holder");
                if same_station {
                    assert_eq!(
                        outcome.unwrap_err().conflict_code(),
                        Some(ConflictCode::RevisionUnavailable)
                    );
                } else {
                    outcome.unwrap();
                }
                Ok(())
            })
            .await
            .unwrap();
    }
    drop(blocker);
    // Reusing the same held Genesis must never authorize reprojection.
    let audit = member
        .committed_event(&realm.event_id())
        .await
        .unwrap()
        .unwrap();
    accept_terminal(&pool, &member.pool, &subject).await;
    refused_without_writes(&member, &install).await;
    assert!(
        member
            .committed_event(&realm.event_id())
            .await
            .unwrap()
            .as_ref()
            == Some(&audit)
    );
}

//! Foreign status admission must seal the zero-boundary original and its
//! only outbound delivery together, including when the request is repeated.

use super::*;

fn admission_lookup(
    peer: &OriginFixture,
    terminal: &AccountStatusRecord,
    at: arkret_canonical::Timestamp,
    block: Option<coland_storage::AccountErasureBlock>,
) -> PersistenceResult<IdempotencyRecord> {
    let mut receipt = ErasureReceipt {
        receipt_id: format!("ak:receipt:{}", uuid::Uuid::now_v7()),
        trigger: ErasureTrigger::AccountStatusRecord {
            account_status_record_id: terminal.account_status_record_id.clone(),
        },
        schema: ErasureReceipt::SCHEMA.into(),
        issuer_id: peer.station.clone(),
        subject: ErasureSubject {
            kind: ErasureSubjectKind::Principal,
            subject_ref: terminal.account_id.principal_id.to_string(),
        },
        applicable_storage_boundaries: vec![],
        supersedes_receipt_id: None,
        scope: None,
        outcome: ErasureAttemptOutcome::NoApplicableBoundaries,
        erased_classes: None,
        verification_linkage: None,
        legal_hold_ref: None,
        completed_at: at,
        issued_at: Some(at),
        proofs: vec![],
    };
    if let Some(block) = block {
        receipt.receipt_id = arkret_models_kernel::governance::erasure::account_erasure_receipt_id(
            &peer.station,
            &terminal.account_status_record_id,
            block.boundary,
        );
        receipt.scope = Some(ErasureScope {
            storage_boundary: block.boundary,
            realm_id: None,
            target_refs: None,
            retention_policy_id: None,
            service_scope: Some("account_status.erasure_execution".to_owned()),
        });
        receipt.outcome = ErasureAttemptOutcome::BlockedByLegalHold;
        receipt.erased_classes = Some(vec![]);
        receipt.legal_hold_ref = Some(block.legal_hold_ref);
        receipt.applicable_storage_boundaries = block.boundaries;
    }
    let bytes = receipt.canonical_proof_input().unwrap();
    let signature = peer.issuer.sign(&bytes);
    peer.issuer
        .verifying_key()
        .verify_strict(&bytes, &signature)
        .unwrap();
    receipt.proofs.push(ErasureReceiptProof {
        verification_method: peer.method.clone(),
        signature: arkret_canonical::base64url_encode(signature.to_bytes()),
    });
    let package = ErasureReceiptPackage { receipt };
    let id = &package.receipt.receipt_id;
    Ok(IdempotencyRecord {
        authenticated_actor: ActorId::service(peer.station.clone()),
        operation: coland_storage::INTERNAL_IDEMPOTENCY_OPERATION.into(),
        idempotency_key: format!("erasure-receipt:lookup:{}:{id}", peer.station),
        request_hash: package.computed_receipt_digest().unwrap().to_string(),
        response_status: 200,
        response_body: serde_json::json!({
            "package": package,
            "acceptance": {"receipt_id":id,"status":"accepted"},
            "authorized_requester_id":terminal.account_authority_id,
        }),
        created_at: at,
        expires_at: at + jiff::SignedDuration::from_hours(24),
    })
}

#[tokio::test]
async fn foreign_clearance_rolls_back_with_delivery_and_reuses_the_original_after_restart() {
    let home = Box::pin(mimi_tuple_tests::source_fixture()).await;
    let peer = Box::pin(OriginFixture::new()).await;
    let store = PgAccountStatusReplicaStore {
        pool: peer.pool.clone(),
    };
    let account = &home.controller.history.account;
    let pcr = home.controller.history.events[0]
        .require_realm_id()
        .unwrap();
    let active = signed_status(&home, account, None, AccountStatus::Active, &pcr);
    append(&store, &peer, &active, &peer.station).await;
    let terminal = signed_status(
        &home,
        account,
        Some(&active),
        AccountStatus::ErasurePending,
        &pcr,
    );
    let ack = signed_receipt(&peer, &terminal, &peer.station);
    let signed = AtomicUsize::new(0);
    let sign = |at, block: Option<coland_storage::AccountErasureBlock>| {
        assert!(block.is_none());
        signed.fetch_add(1, Ordering::SeqCst);
        admission_lookup(&peer, &terminal, at, block)
    };
    let submit = || store.append_with_clearance(&terminal, &ack, Some(&sign));
    let mut conn = peer.pool.get().await.unwrap();
    sql_query(
        "ALTER TABLE federation_outbox ADD CONSTRAINT reject_clearance
        CHECK (endpoint <> '/_arkret/peer/erasure-receipts') NOT VALID",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);
    assert!(Box::pin(submit()).await.is_err());
    assert_eq!(signed.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.current(home.station.as_str(), account).await.unwrap(),
        Some(active)
    );
    let mut conn = peer.pool.get().await.unwrap();
    let rows = sql_query(
        "SELECT COUNT(*) AS value FROM idempotency_keys
        WHERE response_body#>>'{package,trigger,account_status_record_id}'=$1",
    )
    .bind::<Text, _>(terminal.account_status_record_id.as_str())
    .get_result::<Count>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(rows.value, 0);
    sql_query("ALTER TABLE federation_outbox DROP CONSTRAINT reject_clearance")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_eq!(
        Box::pin(submit()).await.unwrap(),
        AccountStatusReplicaAppend::Accepted(ack.clone())
    );
    let reopened = PgAccountStatusReplicaStore {
        pool: peer.pool.clone(),
    };
    let again = signed_receipt(&peer, &terminal, &peer.station);
    assert_eq!(
        Box::pin(reopened.append_with_clearance(&terminal, &again, Some(&sign)))
            .await
            .unwrap(),
        AccountStatusReplicaAppend::Duplicate(ack.clone())
    );
    assert_eq!(signed.load(Ordering::SeqCst), 2);
    assert!(reopened.erasure_pending(10).await.unwrap().is_empty());
    let mut conn = peer.pool.get().await.unwrap();
    assert!(
        execution_row(
            &mut conn,
            &private_intent(&terminal, &ack),
            AccountErasureExecutionState::Pending
        )
        .await
        .unwrap()
        .is_none()
    );
    let payloads = sql_query("SELECT d.payload_json::jsonb AS payload FROM federation_outbox d
        JOIN idempotency_keys i ON i.response_body->'package'=d.payload_json::jsonb
        WHERE d.peer_id=$1 AND d.endpoint='/_arkret/peer/erasure-receipts'
        AND i.response_body#>>'{package,trigger,account_status_record_id}'=$2
        AND d.idempotency_key='ak:outbox:erasure-receipt:' || (i.response_body#>>'{package,receipt_id}')")
        .bind::<Text,_>(home.station.as_str())
        .bind::<Text,_>(terminal.account_status_record_id.as_str())
        .load::<crate::query_rows::JsonPayloadRow>(&mut *conn).await.unwrap();
    assert_eq!(payloads.len(), 1);
    let package: ErasureReceiptPackage =
        serde_json::from_value(payloads[0].payload.clone()).unwrap();
    package.validate_bindings().unwrap();
    assert_eq!(
        package.receipt.outcome,
        ErasureAttemptOutcome::NoApplicableBoundaries
    );
    assert!(package.receipt.scope.is_none());
}

#[tokio::test]
async fn held_capture_freezes_both_boundaries_and_replays_without_another_delivery() {
    let home = Box::pin(mimi_tuple_tests::source_fixture()).await;
    let peer = Box::pin(OriginFixture::new()).await;
    let store = PgAccountStatusReplicaStore {
        pool: peer.pool.clone(),
    };
    let account = &home.controller.history.account;
    let pcr = home.controller.history.events[0]
        .require_realm_id()
        .unwrap();
    let active = signed_status(&home, account, None, AccountStatus::Active, &pcr);
    append(&store, &peer, &active, &peer.station).await;
    let terminal = signed_status(
        &home,
        account,
        Some(&active),
        AccountStatus::ErasurePending,
        &pcr,
    );
    let ack = signed_receipt(&peer, &terminal, &peer.station);
    let mut conn = peer.pool.get().await.unwrap();
    sql_query("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,legal_hold)
        VALUES('retained-capture',repeat('a',64),'application/octet-stream',$1,2,'capture','address',TRUE)")
        .bind::<Text,_>(ActorId::account(account.clone()).to_string()).execute(&mut *conn).await.unwrap();
    drop(conn);
    let calls = AtomicUsize::new(0);
    let sign = |at, block: Option<coland_storage::AccountErasureBlock>| {
        let mut block = block.unwrap();
        if calls.fetch_add(1, Ordering::SeqCst) == 1 {
            block.legal_hold_ref = format!("sha256:{}", "0".repeat(64));
        }
        admission_lookup(&peer, &terminal, at, Some(block))
    };
    // A wrong reference on the second receipt rolls back the first one,
    // the barrier, both intents, the first lookup and its delivery.
    assert!(
        Box::pin(store.append_with_clearance(&terminal, &ack, Some(&sign)))
            .await
            .is_err()
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(
        store.current(home.station.as_str(), account).await.unwrap(),
        Some(active)
    );
    assert_eq!(
        Box::pin(store.append_with_clearance(&terminal, &ack, Some(&sign)))
            .await
            .unwrap(),
        AccountStatusReplicaAppend::Accepted(ack.clone())
    );
    let reopened = PgAccountStatusReplicaStore {
        pool: peer.pool.clone(),
    };
    assert_eq!(
        Box::pin(reopened.append_with_clearance(&terminal, &ack, Some(&sign)))
            .await
            .unwrap(),
        AccountStatusReplicaAppend::Duplicate(ack.clone())
    );
    assert_eq!(calls.load(Ordering::SeqCst), 4);
    assert!(reopened.erasure_pending(10).await.unwrap().is_empty());
    let mut conn = peer.pool.get().await.unwrap();
    let rows = sql_query(
        "SELECT d.payload_json::jsonb AS payload FROM federation_outbox d
        JOIN idempotency_keys i ON i.response_body->'package'=d.payload_json::jsonb
        WHERE d.peer_id=$1 AND d.endpoint='/_arkret/peer/erasure-receipts'
        AND i.response_body#>>'{package,trigger,account_status_record_id}'=$2
        ORDER BY d.payload_json::jsonb#>>'{scope,storage_boundary}'",
    )
    .bind::<Text, _>(home.station.as_str())
    .bind::<Text, _>(terminal.account_status_record_id.as_str())
    .load::<crate::query_rows::JsonPayloadRow>(&mut *conn)
    .await
    .unwrap();
    use ErasureStorageBoundary::{BlobStore, MediaDerivatives};
    let boundaries = [BlobStore, MediaDerivatives];
    assert_eq!(rows.len(), boundaries.len());
    for (row, boundary) in rows.into_iter().zip(boundaries) {
        assert!(!row.payload.to_string().contains("retained-capture"));
        let package: ErasureReceiptPackage = serde_json::from_value(row.payload).unwrap();
        package.validate_bindings().unwrap();
        let receipt = package.receipt;
        assert_eq!(receipt.outcome, ErasureAttemptOutcome::BlockedByLegalHold);
        assert_eq!(receipt.applicable_storage_boundaries, boundaries);
        assert_eq!(receipt.scope.unwrap().storage_boundary, boundary);
        assert!(receipt.legal_hold_ref.unwrap().starts_with("sha256:"));
        assert!(receipt.erased_classes.unwrap().is_empty());
        assert!(receipt.supersedes_receipt_id.is_none());
    }
}

#[tokio::test]
async fn home_backup_hold_precedes_private_purge_and_waits_for_sealed_delivery() {
    let home = Box::pin(crate::key_backup::retention_tests::seed_held_backup()).await;
    let store = PgAccountStatusReplicaStore {
        pool: home.pool.clone(),
    };
    let account = &home.controller.history.account;
    let pcr = home.controller.history.events[0]
        .require_realm_id()
        .unwrap();
    let peer = DidCoreId::new("ak:did_core:web:sealed-destination.example").unwrap();
    let mut conn = home.pool.get().await.unwrap();
    sql_query("INSERT INTO erasure_history_origins(principal_id,station_id,pcr_realm_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING")
        .bind::<Text,_>(account.principal_id.as_str()).bind::<Text,_>(account.station_id.as_str())
        .bind::<Text,_>(pcr.as_str()).execute(&mut *conn).await.unwrap();
    drop(conn);
    store
        .register_erasure_peer(std::slice::from_ref(account), &peer)
        .await
        .unwrap();
    let persistence = crate::PgPersistenceStore::new(home.pool.clone());
    let data = private_invite_inbox(account);
    assert!(matches!(
        persistence
            .account_data()
            .compare_and_set(&data, 0)
            .await
            .unwrap(),
        coland_storage::AccountDataCasResult::Applied(_)
    ));
    let active = signed_status(&home, account, None, AccountStatus::Active, &pcr);
    append(&store, &home, &active, &home.station).await;
    let terminal = signed_status(
        &home,
        account,
        Some(&active),
        AccountStatus::ErasurePending,
        &pcr,
    );
    let ack = signed_receipt(&home, &terminal, &home.station);
    let calls = AtomicUsize::new(0);
    let sign = |at, block: Option<coland_storage::AccountErasureBlock>| {
        let block = block.unwrap();
        assert_eq!(block.boundary, ErasureStorageBoundary::DeviceSecretStore);
        assert!(
            block
                .boundaries
                .contains(&ErasureStorageBoundary::AccountPrivateStore)
        );
        calls.fetch_add(1, Ordering::SeqCst);
        admission_lookup(&home, &terminal, at, Some(block))
    };
    assert_eq!(
        Box::pin(store.append_with_clearance(&terminal, &ack, Some(&sign)))
            .await
            .unwrap(),
        AccountStatusReplicaAppend::Accepted(ack.clone())
    );
    let pending = private_intent(&terminal, &ack);
    let refuse = |_| -> PersistenceResult<ErasureReceiptPackage> {
        panic!("held data reached private purge")
    };
    assert!(
        matches!(complete(&home.pool,&pending,&refuse).await,Err(PersistenceError::Conflict(s)) if s.contains("legal hold"))
    );
    let reopened = PgAccountStatusReplicaStore {
        pool: home.pool.clone(),
    };
    assert_eq!(
        Box::pin(reopened.append_with_clearance(&terminal, &ack, Some(&sign)))
            .await
            .unwrap(),
        AccountStatusReplicaAppend::Duplicate(ack.clone())
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let mut conn = home.pool.get().await.unwrap();
    let intact=sql_query("SELECT EXISTS(SELECT 1 FROM key_backups WHERE actor_id=$1 AND metadata#>'{retention,legal_hold_active}'='true'::jsonb)
        AND NOT EXISTS(SELECT 1 FROM federation_outbox WHERE endpoint='/_arkret/peer/erasure-receipts') AS value")
        .bind::<Text,_>(ActorId::account(account.clone()).to_string()).get_result::<Present>(&mut *conn).await.unwrap();
    assert!(intact.value);
    drop(conn);
    let deadline = ack.accepted_at + jiff::SignedDuration::from_secs(180);
    let signer = |peers| {
        arkret_signatures::account_status::sign_erasure_home_seal(
            &terminal,
            &ack,
            peers,
            &home.issuer,
        )
        .map_err(|err| PersistenceError::Internal(err.to_string()))
    };
    let seal = Box::pin(reopened.seal_erasure_history(&terminal, &ack, None, deadline, &signer))
        .await
        .unwrap();
    assert_eq!(
        Box::pin(
            reopened.seal_erasure_history(&terminal, &ack, None, deadline, &|_| panic!(
                "duplicate home seal"
            ))
        )
        .await
        .unwrap(),
        seal
    );
    assert!(
        !reopened
            .erasure_pending(10)
            .await
            .unwrap()
            .iter()
            .any(|work| work.record == terminal)
    );
    let mut conn = home.pool.get().await.unwrap();
    let delivered = sql_query(
        "SELECT COUNT(*) AS value FROM federation_outbox d
        JOIN idempotency_keys i ON i.response_body->'package'=d.payload_json::jsonb
        WHERE d.peer_id=$1 AND d.endpoint='/_arkret/peer/erasure-receipts'
        AND i.response_body#>>'{package,trigger,account_status_record_id}'=$2
        AND i.response_body#>>'{package,outcome}'='blocked_by_legal_hold'
        AND i.response_body#>>'{package,scope,storage_boundary}'='device_secret_store'",
    )
    .bind::<Text, _>(peer.as_str())
    .bind::<Text, _>(terminal.account_status_record_id.as_str())
    .get_result::<Count>(&mut *conn)
    .await
    .unwrap();
    assert_eq!(delivered.value, 1);
}

#[tokio::test]
async fn retained_blob_allows_only_the_exact_unheld_search_manifest_to_finish() {
    use ErasureStorageBoundary::{BlobStore, ProjectionStore, SearchIndex};
    let home = Box::pin(mimi_tuple_tests::source_fixture()).await;
    let peer = Box::pin(OriginFixture::new()).await;
    let store = PgAccountStatusReplicaStore {
        pool: peer.pool.clone(),
    };
    let account = &home.controller.history.account;
    let pcr = home.controller.history.events[0]
        .require_realm_id()
        .unwrap();
    let active = signed_status(&home, account, None, AccountStatus::Active, &pcr);
    append(&store, &peer, &active, &peer.station).await;
    let terminal = signed_status(
        &home,
        account,
        Some(&active),
        AccountStatus::ErasurePending,
        &pcr,
    );
    let ack = signed_receipt(&peer, &terminal, &peer.station);
    let actor = ActorId::account(account.clone()).to_string();
    let other = ActorId::account(AccountId::new(
        account.principal_id.clone(),
        peer.station.clone(),
    ))
    .to_string();
    let key = format!("event:{}{}", inventory::search_prefix(), "A".repeat(43));
    let mut conn = peer.pool.get().await.unwrap();
    sql_query("INSERT INTO blobs(id,sha256,media_type,uploaded_by,size_bytes,storage_backend,storage_key,legal_hold)
        VALUES('kept',repeat('a',64),'application/octet-stream',$1,2,'local','address',TRUE)")
        .bind::<Text,_>(&actor).execute(&mut *conn).await.unwrap();
    // The only local search copy is a historical event projection. A
    // station with the same principal and an adjacent key must survive.
    sql_query("INSERT INTO account_global_versions(actor_key,channel,item_key,channel_position,revision,valid_until,payload)
        VALUES($1,'account_data_events',$3,1,1,2,'{}'),($2,'account_data_events',$3,1,1,NULL,'{}'),
        ($1,'account_data_events','event:other',2,2,NULL,'{}')")
        .bind::<Text,_>(&actor).bind::<Text,_>(&other).bind::<Text,_>(&key)
        .execute(&mut *conn).await.unwrap();
    drop(conn);
    let sign = |at, block| admission_lookup(&peer, &terminal, at, block);
    assert_eq!(
        Box::pin(store.append_with_clearance(&terminal, &ack, Some(&sign)))
            .await
            .unwrap(),
        AccountStatusReplicaAppend::Accepted(ack.clone())
    );
    let mut jobs = store.erasure_pending(1).await.unwrap();
    assert_eq!(jobs.len(), 1);
    let job = jobs.pop().unwrap();
    assert_eq!(job.record, terminal);
    assert_eq!(job.boundaries, [BlobStore, ProjectionStore, SearchIndex]);
    let pending = &job.pending;
    assert_eq!(pending.storage_boundary, SearchIndex);
    // A valid signature over a truncated manifest cannot commit any delete.
    let truncated = |at| completion(pending, &peer, at);
    assert!(
        matches!(Box::pin(complete(&peer.pool,pending,&truncated)).await,Err(PersistenceError::Conflict(message)) if message.contains("signed completion"))
    );
    let mut conn = peer.pool.get().await.unwrap();
    let before =
        sql_query("SELECT COUNT(*) AS value FROM account_global_versions WHERE item_key=$1")
            .bind::<Text, _>(&key)
            .get_result::<Count>(&mut *conn)
            .await
            .unwrap();
    assert_eq!(before.value, 2);
    drop(conn);
    let signed = |at| completion_with_manifest(pending, &peer, at, job.boundaries.clone());
    let done = Box::pin(complete(&peer.pool, pending, &signed))
        .await
        .unwrap();
    let receipt = &done.package.as_ref().unwrap().receipt;
    assert_eq!(receipt.applicable_storage_boundaries, job.boundaries);
    assert_eq!(
        receipt.erased_classes.as_deref(),
        Some([ErasedClass::SearchIndexEntries].as_slice())
    );
    let reopened = PgAccountStatusReplicaStore {
        pool: peer.pool.clone(),
    };
    let again = reopened.erasure_pending(1).await.unwrap().pop().unwrap();
    assert_eq!(again.pending, *pending);
    let never =
        |_| -> PersistenceResult<ErasureReceiptPackage> { panic!("resigned a completed boundary") };
    assert_eq!(
        Box::pin(complete(&reopened.pool, &again.pending, &never))
            .await
            .unwrap(),
        done
    );
    assert_eq!(
        Box::pin(reopened.append_with_clearance(
            &terminal,
            &ack,
            Some(&|_, _| panic!("resigned hold"))
        ))
        .await
        .unwrap(),
        AccountStatusReplicaAppend::Duplicate(ack.clone())
    );
    let mut conn = peer.pool.get().await.unwrap();
    let intact=sql_query("SELECT EXISTS(SELECT 1 FROM blobs WHERE id='kept' AND legal_hold)
        AND NOT EXISTS(SELECT 1 FROM account_global_versions WHERE actor_key=$1 AND item_key=$3)
        AND EXISTS(SELECT 1 FROM account_global_versions WHERE actor_key=$2 AND item_key=$3)
        AND EXISTS(SELECT 1 FROM account_global_versions WHERE actor_key=$1 AND item_key='event:other')
        AND (SELECT count(*) FROM federation_outbox WHERE endpoint='/_arkret/peer/erasure-receipts')=1 AS value")
        .bind::<Text,_>(&actor).bind::<Text,_>(&other).bind::<Text,_>(&key)
        .get_result::<Present>(&mut *conn).await.unwrap();
    assert!(intact.value);
    let mut delivered = done;
    delivered.state = AccountErasureExecutionState::FanoutEnqueued;
    let row = IdempotencyRecord {
        authenticated_actor: ActorId::service(peer.station.clone()),
        operation: coland_storage::INTERNAL_IDEMPOTENCY_OPERATION.into(),
        idempotency_key: delivered.key(delivered.state),
        request_hash: delivered.request_hash().unwrap(),
        response_status: 200,
        response_body: serde_json::to_value(&delivered).unwrap(),
        created_at: ack.accepted_at,
        expires_at: ack.accepted_at + jiff::SignedDuration::from_hours(24),
    };
    crate::idempotency::record_exact_idempotency_in_connection(&mut conn, &row)
        .await
        .unwrap();
    drop(conn);
    assert!(reopened.erasure_pending(1).await.unwrap().is_empty());
}

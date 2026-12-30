//! Foreign status admission must seal the zero-boundary original and its
//! only outbound delivery together, including when the request is repeated.

use super::*;

fn empty_lookup(
    peer: &OriginFixture,
    terminal: &AccountStatusRecord,
    at: arkret_canonical::Timestamp,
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
    let sign = |at| {
        signed.fetch_add(1, Ordering::SeqCst);
        empty_lookup(&peer, &terminal, at)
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

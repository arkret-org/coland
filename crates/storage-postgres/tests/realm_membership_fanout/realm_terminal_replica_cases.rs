#[path = "../support/terminal_rows.rs"]
mod terminal_rows;
use terminal_rows::terminal_persistent_rows;

use super::*;

/// A terminal notification cannot extend a departed holder's canonical prefix.
/// A different joined member on the same Station preserves replication authority.
#[tokio::test]
async fn terminal_replication_respects_last_member_departure_after_restart() {
    use arkret_models_kernel::governance::realm_lifecycle::RealmTombstonePayload;
    for another_member_remains in [false, true] {
        let database = TestDatabase::lease().await;
        let pool = database.pool();
        let store = PgAuthorityCommitStore { pool: pool.clone() };
        let governor = TestDatabase::lease().await;
        let governor_pool = governor.pool();
        let unit = heap_future(|| admit(&governor_pool, "terminal-departure", "public")).await;
        let last = unit.transactions.last().unwrap();
        let alice = remote_member("terminal-departure-alice");
        let join = membership_request(last, alice.clone(), &alice, "join");
        store
            .install_committed_replica(&replica(&unit, &join, true))
            .await
            .unwrap();
        Box::pin(anchor_at_join(
            &governor_pool,
            &store,
            &unit,
            &join,
            vec![joined_row(&join, &alice)],
        ))
        .await;
        let mut previous = join.authority_commit.clone();
        if another_member_remains {
            let bob = remote_member("terminal-departure-bob");
            let bob_join = membership_request(&previous, bob.clone(), &bob, "join");
            store
                .install_committed_replica(&replica(&unit, &bob_join, false))
                .await
                .unwrap();
            previous = bob_join.authority_commit;
        }
        let leave = membership_request(&previous, alice.clone(), &alice, "leave");
        store
            .install_committed_replica(&replica(&unit, &leave, false))
            .await
            .unwrap();
        assert_eq!(
            member_state(
                &pool,
                &last.event.require_realm_id().expect("Realm fixture"),
                &alice
            )
            .await
            .as_deref(),
            Some("leave")
        );
        let before = terminal_persistent_rows(&pool).await;
        let mut source = leave.authority_commit.clone();
        source.producer_signer_fact = last.producer_signer_fact.clone();
        let terminal = sourced(next_request(
            &source,
            arkret_wire::EventKind::RealmTombstone,
            &founder(),
            RealmTombstonePayload::new(
                None,
                "ak:realm:ASR8x2N1qyfyy6I-eob3l-FNhx4FPBTyMJrIfifkksgW"
                    .parse()
                    .unwrap(),
                "migration after membership change",
            )
            .to_value()
            .unwrap(),
            last.commit.committed_at,
        ));
        // Recreate the store so authorization must come from durable facts.
        let restarted = PgAuthorityCommitStore { pool: pool.clone() };
        // The terminal is still a candidate here. Check the recipient's durable
        // hosted-member gate; sender obligations require an accepted source Event.
        assert_eq!(
            restarted
                .replica_stream_has_hosted_member(
                    &terminal.authority_commit.commit.stream_ref,
                    &member_station(),
                )
                .await
                .unwrap(),
            Some(another_member_remains),
        );
        if another_member_remains {
            assert_eq!(
                restarted
                    .install_committed_replica(
                        &with_origin_bundle(&governor_pool, replica(&unit, &terminal, false)).await
                    )
                    .await
                    .unwrap(),
                CommittedReplicaOutcome::Stored
            );
        } else {
            for _ in 0..2 {
                let error = restarted
                    .install_committed_replica(
                        &with_origin_bundle(&governor_pool, replica(&unit, &terminal, false)).await,
                    )
                    .await
                    .unwrap_err();
                assert_code(&error, ConflictCode::CapabilityDenied);
                assert_eq!(terminal_persistent_rows(&pool).await, before);
                assert!(
                    restarted
                        .committed_event(&terminal.authority_commit.event.event_id)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
            assert!(
                restarted
                    .committed_event(&leave.authority_commit.event.event_id)
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                restarted
                    .committed_event(&join.authority_commit.event.event_id)
                    .await
                    .unwrap()
                    .is_some()
            );
        }
    }
}

fn signed_audit_source(
    previous: &AuthorityCommitTransaction,
    kind: arkret_wire::EventKind,
    payload: serde_json::Value,
) -> EventCommitRequest {
    let actor = arkret_wire::ActorId::service(previous.expected_authority.service_id.clone());
    if kind == arkret_wire::EventKind::AuditAccessed {
        let typed: arkret_models_kernel::events_payloads::audit::AuditAccessedPayload =
            serde_json::from_value(payload.clone()).unwrap();
        assert!(payload.get("writer_actor_id").is_none());
        assert_eq!(typed.target_ref, previous.event.event_id.as_str());
        assert_eq!(typed.accessed_at, previous.commit.committed_at);
    } else if kind == arkret_wire::EventKind::AuditErasureReceipt {
        let typed: arkret_models_kernel::governance::erasure::ErasureReceipt =
            serde_json::from_value(payload.clone()).unwrap();
        typed.validate_minimal().unwrap();
        assert_eq!(typed.issuer_id, previous.expected_authority.service_id);
        assert_eq!(
            typed
                .scope
                .as_ref()
                .and_then(|scope| scope.realm_id.as_ref()),
            Some(&previous.event.require_realm_id().expect("Realm fixture"))
        );
        let arkret_models_kernel::events_payloads::event_wire::ErasureTrigger::Event { event_id } =
            &typed.trigger
        else {
            panic!("terminal audit fixture must bind an Event trigger");
        };
        assert_eq!(typed.subject.subject_ref, event_id.as_str());
        assert_eq!(
            previous.event.payload.get("target_ref"),
            Some(&serde_json::json!(event_id))
        );
    }
    let at = previous.commit.committed_at;
    let mut event = ordinary_realm::event_for_actor(
        kind,
        arkret_wire::ScopeRef::Realm {
            realm_id: previous.event.require_realm_id().expect("Realm fixture"),
        },
        actor,
        payload,
        at,
    );
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let method = "did:web:ordinary-station.example#audit-source-key";
    let key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: key.verifying_key().to_bytes().to_vec(),
    };
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::new(key.clone(), method);
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    let event = authored.into_event();
    assert_eq!(
        event.actor_id,
        arkret_wire::ActorId::service(previous.expected_authority.service_id.clone())
    );
    arkret_event_draft::validate_event_for_submit(&event).unwrap();
    arkret_signatures::verify_ed25519_event_proof(
        event.producer_proof.as_ref().unwrap(),
        &arkret_canonical::canonical_json_bytes(&event.digest_payload().unwrap()).unwrap(),
        &event.actor_id,
        &public,
    )
    .unwrap();
    let mut request = ordinary_realm::request_for_event(previous, event, at);
    let commit = &mut request.authority_commit.commit;
    let identity =
        arkret_canonical::canonical::unsigned_value(commit, &["commit_id", "signature"]).unwrap();
    commit.commit_id = arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
        arkret_canonical::canonical_json_bytes(&identity).unwrap(),
    ));
    let unsigned = arkret_canonical::canonical::unsigned_value(commit, &["signature"]).unwrap();
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        arkret_wire::DidUrl::new(method).unwrap(),
        at,
        &key,
    )
    .unwrap();
    arkret_signatures::detached_object::verify_detached_object_signature(
        &commit.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::StreamCommit,
        &public,
    )
    .unwrap();
    sourced(request)
}

fn signed_terminal_receipt(terminal: &AuthorityCommitTransaction) -> serde_json::Value {
    use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
    use arkret_models_kernel::governance::erasure::{
        ErasureAttemptOutcome, ErasureReceipt, ErasureReceiptProof, ErasureScope,
        ErasureStorageBoundary, ErasureSubject, ErasureSubjectKind,
    };
    let receipt_id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
    let at = terminal.commit.committed_at;
    let subject = ErasureSubject {
        kind: ErasureSubjectKind::Event,
        subject_ref: terminal.event.event_id.to_string(),
    };
    let scope = ErasureScope {
        storage_boundary: ErasureStorageBoundary::ServiceDefined,
        realm_id: Some(terminal.event.require_realm_id().expect("Realm fixture")),
        target_refs: Some(vec![subject.subject_ref.clone()]),
        retention_policy_id: None,
        service_scope: Some("trusted-source terminal audit fixture".to_owned()),
    };
    let trigger = ErasureTrigger::Event {
        event_id: terminal.event.event_id.clone(),
    };
    let mut receipt = ErasureReceipt {
        schema: ErasureReceipt::SCHEMA.to_owned(),
        receipt_id,
        trigger: trigger.clone(),
        issuer_id: terminal.expected_authority.service_id.clone(),
        subject: subject.clone(),
        applicable_storage_boundaries: vec![scope.storage_boundary],
        supersedes_receipt_id: None,
        scope: Some(scope.clone()),
        outcome: ErasureAttemptOutcome::PartiallyCompleted,
        erased_classes: Some(Vec::new()),
        verification_linkage: None,
        legal_hold_ref: None,
        completed_at: at,
        issued_at: None,
        proofs: Vec::new(),
    };
    let bytes = receipt.canonical_proof_input().unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&[83; 32]);
    let signature = arkret_signatures::sign_native_ed25519(&key, &bytes);
    let public = arkret_signatures::PublicKeyMaterial::Ed25519Raw {
        bytes: key.verifying_key().to_bytes().to_vec(),
    };
    arkret_signatures::verify_ed25519_raw_transcript_signature(&bytes, &signature, &public)
        .unwrap();
    receipt.proofs.push(ErasureReceiptProof {
        verification_method: arkret_wire::DidUrl::new(
            "did:web:ordinary-station.example#audit-source-key",
        )
        .unwrap(),

        signature,
    });
    receipt.validate_minimal().unwrap();
    assert_eq!(receipt.trigger, trigger);
    assert_eq!(receipt.subject, subject);
    assert_eq!(receipt.scope.as_ref(), Some(&scope));
    assert_eq!(
        receipt.subject.subject_ref,
        terminal.event.event_id.as_str()
    );
    assert_eq!(
        receipt.scope.as_ref().unwrap().target_refs,
        Some(vec![terminal.event.event_id.to_string()])
    );
    assert!(receipt.verification_linkage.is_none());
    let mut stale = serde_json::to_value(&receipt).unwrap();
    stale["retained_stub"] = serde_json::Value::Null;
    assert!(serde_json::from_value::<ErasureReceipt>(stale).is_err());
    assert_eq!(receipt.canonical_proof_input().unwrap(), bytes);
    assert_eq!(
        receipt.scope.as_ref().unwrap().realm_id.as_ref(),
        Some(&terminal.event.require_realm_id().expect("Realm fixture"))
    );
    let payload = serde_json::to_value(&receipt).unwrap();
    let decoded: ErasureReceipt = serde_json::from_value(payload.clone()).unwrap();
    assert_eq!(decoded, receipt);
    decoded.validate_minimal().unwrap();
    payload
}

async fn retained_terminal_rows(pool: &PgPool, realm: &arkret_wire::RealmId) -> serde_json::Value {
    let mut snapshot = terminal_persistent_rows(pool).await;
    for (alias, table) in [
        ("events", "canonical_events"),
        ("commits", "stream_commits"),
    ] {
        let count = snapshot[table]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["realm_id"] == realm.as_str())
            .count();
        snapshot[alias] = serde_json::json!(count);
    }
    let business = snapshot
        .as_object()
        .unwrap()
        .iter()
        .filter(|(table, _)| table.ends_with("current_states"))
        .map(|(table, rows)| (table.clone(), rows.clone()))
        .collect::<serde_json::Map<_, _>>();
    snapshot["current"] = serde_json::Value::Object(business);
    snapshot["outbox"] = snapshot["event_federation_outbox"].clone();
    snapshot
}
/// Exercise the member Station's real committed-replication transaction,
/// including the held head and rollback, rather than just the lifecycle gate.
#[tokio::test]
async fn replica_terminal_admission_is_atomic_and_preserves_retained_history() {
    use arkret_models_kernel::governance::realm_lifecycle::RealmTombstonePayload;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let governor = TestDatabase::lease().await;
    let governor_pool = governor.pool();
    let unit = heap_future(|| admit(&governor_pool, "replica-terminal", "public")).await;
    let realm = unit.transactions[0]
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let last = unit.transactions.last().unwrap();
    let alice = remote_member("replica-terminal-alice");
    let join = membership_request(last, alice.clone(), &alice, "join");
    store
        .install_committed_replica(&replica(&unit, &join, true))
        .await
        .unwrap();
    Box::pin(anchor_at_join(
        &governor_pool,
        &store,
        &unit,
        &join,
        vec![joined_row(&join, &alice)],
    ))
    .await;
    let mut source = join.authority_commit.clone();
    source.producer_signer_fact = last.producer_signer_fact.clone();
    let before = retained_terminal_rows(&pool, &realm).await;
    let successor = "ak:realm:ASR8x2N1qyfyy6I-eob3l-FNhx4FPBTyMJrIfifkksgW"
        .parse()
        .unwrap();
    let terminal_payload = RealmTombstonePayload::new(None, successor, "migrated")
        .to_value()
        .unwrap();
    let mut missing_successor = terminal_payload.clone();
    missing_successor
        .as_object_mut()
        .unwrap()
        .remove("successor_realm_id");
    for (payload, expected_refusal) in [
        (missing_successor, "missing field `successor_realm_id`"),
        (
            RealmTombstonePayload::new(None, realm.clone(), "self")
                .to_value()
                .unwrap(),
            "successor must differ from the terminating Realm",
        ),
    ] {
        let request = sourced(next_request(
            &source,
            arkret_wire::EventKind::RealmTombstone,
            &founder(),
            payload,
            last.commit.committed_at,
        ));
        let error = store
            .install_committed_replica(
                &with_origin_bundle(&governor_pool, replica(&unit, &request, false)).await,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains(expected_refusal), "{error}");
        assert!(
            !error.to_string().contains("realm_terminal_state"),
            "{error}"
        );
        assert_eq!(retained_terminal_rows(&pool, &realm).await, before);
        assert!(
            store
                .committed_event(&request.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
    }

    let terminal = sourced(next_request(
        &source,
        arkret_wire::EventKind::RealmTombstone,
        &founder(),
        terminal_payload,
        last.commit.committed_at,
    ));
    assert_eq!(
        store
            .install_committed_replica(
                &with_origin_bundle(&governor_pool, replica(&unit, &terminal, false)).await
            )
            .await
            .unwrap(),
        CommittedReplicaOutcome::Stored
    );
    let accepted = retained_terminal_rows(&pool, &realm).await;
    assert_eq!(
        accepted["events"].as_i64().unwrap(),
        before["events"].as_i64().unwrap() + 1
    );
    assert_eq!(
        accepted["commits"].as_i64().unwrap(),
        before["commits"].as_i64().unwrap() + 1
    );
    assert_eq!(accepted["outbox"], before["outbox"]);
    for (kind, payload) in [
        (
            arkret_wire::EventKind::RealmProfile,
            serde_json::json!({
                "expected_commit_id": unit.transactions[1].commit.commit_id,
                "profile": {"schema":"ak.schema.realm_profile.v1","title":"forbidden"}
            }),
        ),
        (
            arkret_wire::EventKind::RealmLifecycleSet,
            serde_json::json!({"expected_commit_id":null,"archived":false,"frozen":false}),
        ),
        (
            arkret_wire::EventKind::RealmTombstone,
            RealmTombstonePayload::new(
                None,
                "ak:realm:AZpEa1TBWdyQensfzl-MJg8_sdcSNKSeAKHbyCN5ZXjb"
                    .parse()
                    .unwrap(),
                "repeat",
            )
            .to_value()
            .unwrap(),
        ),
    ] {
        let request = sourced(next_request(
            &terminal.authority_commit,
            kind,
            &founder(),
            payload,
            last.commit.committed_at,
        ));
        let error = store
            .install_committed_replica(
                &with_origin_bundle(&governor_pool, replica(&unit, &request, false)).await,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("failed_precondition"), "{error}");
        assert!(
            !error.to_string().contains("realm_terminal_state"),
            "{error}"
        );
        assert_eq!(retained_terminal_rows(&pool, &realm).await, accepted);
        assert!(
            store
                .committed_event(&request.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        store
            .install_committed_replica(
                &with_origin_bundle(&governor_pool, replica(&unit, &terminal, false)).await
            )
            .await
            .unwrap(),
        CommittedReplicaOutcome::Duplicate
    );
    assert_eq!(retained_terminal_rows(&pool, &realm).await, accepted);
    let retained = store
        .committed_event(&join.authority_commit.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retained.event, join.authority_commit.event);
    assert_eq!(retained.commit, join.authority_commit.commit);

    // These source-trusted audit announcements have real SDK-verified producer,
    // Commit and receipt signatures. They do not exercise the source author's
    // audit-read/erasure operation or claim physical deletion by this replica.
    let access_payload = arkret_models_kernel::events_payloads::audit::AuditAccessedPayload {
        access_kind: arkret_models_kernel::events_payloads::audit::AuditAccessedKind::Other,
        target_actor_id: None,
        target_ref: terminal.authority_commit.event.event_id.to_string(),
        late_recovery_original_event_id: None,
        purpose: arkret_wire::NonEmptyString::new("retained terminal history audit").unwrap(),
        accessed_at: terminal.authority_commit.commit.committed_at,
    };
    assert_eq!(
        access_payload.target_ref,
        terminal.authority_commit.event.event_id.as_str()
    );
    let access = signed_audit_source(
        &terminal.authority_commit,
        arkret_wire::EventKind::AuditAccessed,
        serde_json::to_value(access_payload).unwrap(),
    );
    let receipt = signed_audit_source(
        &access.authority_commit,
        arkret_wire::EventKind::AuditErasureReceipt,
        signed_terminal_receipt(&terminal.authority_commit),
    );
    let mut previous_rows = accepted.clone();
    for (index, audit) in [access, receipt].iter().enumerate() {
        assert_eq!(
            store
                .install_committed_replica(
                    &with_origin_bundle(&governor_pool, replica(&unit, audit, false)).await
                )
                .await
                .unwrap(),
            CommittedReplicaOutcome::Stored
        );
        let rows = retained_terminal_rows(&pool, &realm).await;
        for (table, identity, admitted_id) in [
            (
                "canonical_events",
                "id",
                audit.authority_commit.event.event_id.as_str(),
            ),
            (
                "stream_commits",
                "commit_id",
                audit.authority_commit.commit.commit_id.as_str(),
            ),
        ] {
            assert_eq!(
                rows[table].as_array().unwrap().len(),
                previous_rows[table].as_array().unwrap().len() + 1,
                "Audit must append exactly one {table} row"
            );
            let retained = rows[table]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| {
                    if table == "canonical_events" {
                        row["envelope"]["event_id"] != admitted_id
                    } else {
                        row[identity] != admitted_id
                    }
                })
                .cloned()
                .collect::<Vec<_>>();
            assert_eq!(
                serde_json::json!(retained),
                previous_rows[table],
                "Audit changed retained {table}"
            );
        }
        assert_eq!(rows["current"], accepted["current"]);
        assert_eq!(rows["outbox"], accepted["outbox"]);
        for table in [
            "federation_outbox",
            "realm_authorities",
            "replica_stream_anchors",
            "replica_authorization_rows",
            "account_summary_current",
            "account_summary_versions",
            "account_summary_clock",
        ] {
            assert_eq!(rows[table], accepted[table], "Audit changed {table}");
        }
        let commit = &audit.authority_commit.commit;
        let latest = rows["stream_commits"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["realm_id"] == realm.as_str())
            .max_by_key(|row| row["stream_position"].as_u64().unwrap())
            .unwrap();
        assert_eq!(latest["commit_id"], serde_json::json!(commit.commit_id));
        assert_eq!(
            latest["stream_position"],
            serde_json::json!(commit.stream_position)
        );
        let cut = rows["replica_authorization_cuts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| {
                row["realm_id"] == realm.as_str()
                    && row["source_stream_ref"] == serde_json::to_value(&commit.stream_ref).unwrap()
            })
            .unwrap();
        assert_eq!(cut["head_commit_id"], serde_json::json!(commit.commit_id));
        assert_eq!(
            cut["head_stream_position"],
            serde_json::json!(commit.stream_position)
        );
        assert_eq!(
            rows["events"].as_i64().unwrap(),
            accepted["events"].as_i64().unwrap() + index as i64 + 1
        );
        assert_eq!(
            rows["commits"].as_i64().unwrap(),
            accepted["commits"].as_i64().unwrap() + index as i64 + 1
        );
        let held = store
            .committed_event(&audit.authority_commit.event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held.event, audit.authority_commit.event);
        assert_eq!(held.commit, audit.authority_commit.commit);
        previous_rows = rows;
    }
}

/// The second Full fails inside its installer after the first has advanced
/// the held head. Neither the head nor the first Event may survive rollback.
#[tokio::test]
async fn scan_page_rolls_back_a_bad_tail_and_rechecks_locked_tenure() {
    heap_future(scan_page_rolls_back_a_bad_tail_and_rechecks_locked_tenure_case).await;
}

async fn scan_page_rolls_back_a_bad_tail_and_rechecks_locked_tenure_case() {
    use coland_storage::ScannedReplica;
    let database = TestDatabase::lease().await;
    let pool = database.pool();
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let governor = TestDatabase::lease().await;
    let governor_pool = governor.pool();
    let unit = heap_future(|| admit(&governor_pool, "scan-page-rollback", "public")).await;
    let alice = remote_member("scan-page-alice");
    let join = membership_request(
        unit.transactions.last().unwrap(),
        alice.clone(),
        &alice,
        "join",
    );
    store
        .install_committed_replica(&replica(&unit, &join, true))
        .await
        .unwrap();
    anchor_at_join(
        &governor_pool,
        &store,
        &unit,
        &join,
        vec![joined_row(&join, &alice)],
    )
    .await;
    let stream = &join.authority_commit.commit.stream_ref;
    let before = store.held_stream_head_commit(stream).await.unwrap();
    let bob = remote_member("scan-page-bob");
    let second_join = membership_request(&join.authority_commit, bob.clone(), &bob, "join");
    let leave = membership_request(&second_join.authority_commit, bob.clone(), &bob, "leave");
    let first = replica(&unit, &second_join, false);
    let second = replica(&unit, &leave, false);
    let mut bad = second.clone();
    bad.event = first.event.clone();
    let page = |tail| {
        [
            ScannedReplica::Full(Box::new(first.clone())),
            ScannedReplica::Full(Box::new(tail)),
        ]
    };
    // A stale exact answer naming another message must be refused in
    // preflight, before the first row is even offered to the installer.
    let mut stale = second.clone();
    stale.event.kind = arkret_wire::EventKind::MessageRedact;
    stale.event.payload = serde_json::from_value(serde_json::json!({
        "message_id": arkret_wire::MessageId::from_event_id(&first.event.event_id)
    }))
    .unwrap();
    stale.scan_redaction = Some(Box::new(arkret_wire::CurrentState::Value {
        selector: arkret_wire::CurrentSelector::ObjectRedaction {
            target_ref: arkret_wire::MessageId::from_event_id(&second.event.event_id).to_string(),
        },
        revision: arkret_wire::CurrentRevision {
            commit_id: second.commit.commit_id.clone(),
            stream_position: second.commit.stream_position,
        },
        value: serde_json::json!({}),
    }));
    let error = store
        .install_scan_page(&page(stale), false)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("revision_unavailable"));
    assert_eq!(store.held_stream_head_commit(stream).await.unwrap(), before);
    assert!(store.install_scan_page(&page(bad), false).await.is_err());
    assert_eq!(store.held_stream_head_commit(stream).await.unwrap(), before);
    assert!(
        store
            .committed_event(&first.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    let valid = page(second);
    assert_eq!(
        store.install_scan_page(&valid, false).await.unwrap(),
        vec![CommittedReplicaOutcome::Stored; 2]
    );
    let after = store.held_stream_head_commit(stream).await.unwrap();
    assert_eq!(after.as_ref(), Some(&leave.authority_commit.commit));
    store
        .record_remote_authority(
            &successor_authority(governance_authority(&unit)),
            &member_station(),
        )
        .await
        .unwrap();
    // A stale page cannot use duplicate handling to bypass the authority fence.
    let err = store.install_scan_page(&valid, false).await.unwrap_err();
    assert!(err.to_string().contains("revision_unavailable"));
    assert_eq!(store.held_stream_head_commit(stream).await.unwrap(), after);
}

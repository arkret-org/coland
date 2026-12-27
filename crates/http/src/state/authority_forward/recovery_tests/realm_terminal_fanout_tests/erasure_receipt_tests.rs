//! Independent receipt delivery to historical holders through production TLS.
//! Partial outcomes exercise the notification rail without claiming byte erasure.
use std::sync::atomic::{AtomicU8, Ordering};

use arkret_models_kernel::events_payloads::event_wire::ErasureTrigger;
use arkret_models_kernel::governance::erasure::*;
use salvo::prelude::*;

use super::*;
use crate::routing::federation::{erasure_receipts, outbox};

mod empty_feedback;

pub(super) struct ReceiptAckFault(pub(super) Arc<AtomicU8>);

#[salvo::handler]
impl ReceiptAckFault {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        ctrl.call_next(req, depot, res).await;
        let mode = self.0.as_ref().load(Ordering::SeqCst);
        if mode == 0
            || req.uri().path() != outbox::ERASURE_RECEIPT_ENDPOINT
            || res.status_code.unwrap_or(StatusCode::OK) != StatusCode::OK
        {
            return;
        }
        let original = res.take_body();
        if mode == 6 {
            // The peer has accepted the request but the entire reply body is lost.
            res.status_code(StatusCode::OK);
            return;
        }
        let value = if mode == 1 {
            serde_json::json!({"status":"accepted"})
        } else {
            let salvo::http::ResBody::Once(bytes) = original else {
                panic!("receipt response must be buffered JSON");
            };
            let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            match mode {
                2 => value["proof"]["jws"] = serde_json::json!("tampered receiver signature"),
                3 => {
                    value = serde_json::json!({"status":"accepted",
                    "receipt_id":format!("ak:receipt:{}",uuid::Uuid::now_v7())})
                }
                4 | 5 => {
                    let receipt_id = if mode == 4 {
                        serde_json::json!(format!("ak:receipt:{}", uuid::Uuid::now_v7()))
                    } else {
                        value["receipt_id"].clone()
                    };
                    value = serde_json::json!({"status":"rejected","receipt_id":receipt_id,
                        "reason_code":"erasure_receipt_proof_invalid"});
                }
                _ => unreachable!(),
            }
            value
        };
        res.render(Json(value));
    }
}

async fn signed_request(
    source: &AppState,
    receiver: &AppState,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    key: &str,
) -> (u16, Vec<u8>) {
    let url = format!(
        "{}{}",
        receiver.config().public_base_url.trim_end_matches('/'),
        path
    );
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in [
        ("content-type", "application/json".to_owned()),
        ("idempotency-key", key.to_owned()),
        ("source-service-id", source.service_id().to_owned()),
        ("destination-service-id", receiver.service_id().to_owned()),
        (
            "source-trust-domain",
            source.config().trust_domain.to_string(),
        ),
        (
            "destination-trust-domain",
            receiver.config().trust_domain.to_string(),
        ),
    ] {
        headers.insert(
            reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    if method == "GET" {
        headers.remove("idempotency-key");
        headers.remove("content-type");
        headers.remove("content-digest");
    }
    let (url, client) = crate::security::validate_http_url_for_egress_with_pinned_client(
        &url,
        "receipt rail test",
        source.config().development_mode,
        std::time::Duration::from_secs(20),
    )
    .unwrap();
    if let Some(bytes) = body {
        headers.insert(
            "content-digest",
            outbox::content_digest_header_value(bytes).parse().unwrap(),
        );
    }
    let request = if let Some(body) = body {
        assert_eq!(method, "POST");
        let headers = outbox::rfc9421_sign(source, headers, method, &url);
        client.post(url).headers(headers).body(body.to_vec())
    } else {
        // A receipt read signs the exact target URI, including issuer_id.
        // It has no JSON entity or idempotency key.
        use arkret_signatures::http_signature::{
            HttpSignatureScenario, SignedRequestParts, sign_http_message_for_scenario,
        };
        assert_eq!(method, "GET");
        let domains: &[&str] = if source.config().trust_domain == receiver.config().trust_domain {
            headers.remove("source-trust-domain");
            headers.remove("destination-trust-domain");
            &[]
        } else {
            &["source-trust-domain", "destination-trust-domain"]
        };
        let parts = SignedRequestParts {
            method: method.to_owned(),
            target_uri: url.to_string(),
            authority: url[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
            path: url.path().to_owned(),
            body_digest: None,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap().to_owned()))
                .collect(),
        };
        let signed = sign_http_message_for_scenario(
            &parts,
            HttpSignatureScenario::ServiceToServiceV1,
            domains,
            "sig1",
            &crate::routing::federation::federation_service_signature_key_id(
                source.service_did().as_str(),
            ),
            arkret_canonical::Timestamp::now().as_second(),
            source.station_signing_key().as_ref(),
        )
        .unwrap();
        client
            .get(url)
            .headers(headers)
            .header("signature-input", signed.signature_input_header)
            .header("signature", signed.signature_header)
    };
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.bytes().await.unwrap().to_vec())
}

async fn snapshot(pool: &PgPool) -> serde_json::Value {
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        value: serde_json::Value,
    }
    let mut rows = terminal_persistent_rows(pool).await;
    let mut conn = pool.get().await.unwrap();
    let idempotency: Row = diesel::sql_query("SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY actor_key,operation,idempotency_key),'[]'::jsonb) AS value FROM idempotency_keys r")
        .get_result(&mut *conn).await.unwrap();
    rows["idempotency_keys"] = idempotency.value;
    rows
}

async fn sign_package(state: &AppState, package: &mut ErasureReceiptPackage) {
    sign_schema_valid_package(state, package).await;
    package.validate_bindings().unwrap();
}

async fn sign_schema_valid_package(state: &AppState, package: &mut ErasureReceiptPackage) {
    package.receipt.proofs.clear();
    let (_, method) = state.current_service_receipt_binding().await.unwrap();
    package.receipt.proofs.push(ErasureReceiptProof {
        verification_method: method,

        signature: arkret_signatures::sign_native_ed25519(
            state.station_signing_key().as_ref(),
            &package.receipt.canonical_proof_input().unwrap(),
        ),
    });
    package.receipt.validate_schema().unwrap();
}

async fn package(
    source: &AppState,
    target: &coland_storage::AuthorityCommitTransaction,
    redaction: &coland_storage::AuthorityCommitTransaction,
) -> ErasureReceiptPackage {
    let id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let trigger = ErasureTrigger::Event {
        event_id: redaction.event.event_id.clone(),
    };
    let subject = ErasureSubject {
        kind: ErasureSubjectKind::Event,
        subject_ref: target.event.event_id.to_string(),
    };
    let scope = ErasureScope {
        storage_boundary: ErasureStorageBoundary::ServiceDefined,
        realm_id: Some(target.event.require_realm_id().expect("Realm fixture")),
        target_refs: Some(vec![subject.subject_ref.clone()]),
        retention_policy_id: None,
        service_scope: Some("independent receipt rail verification".into()),
    };
    let mut package = ErasureReceiptPackage {
        receipt: ErasureReceipt {
            receipt_id: id,
            trigger,
            schema: ErasureReceipt::SCHEMA.into(),
            issuer_id: source.service_core_id(),
            subject,
            applicable_storage_boundaries: vec![
                ErasureStorageBoundary::ProjectionStore,
                scope.storage_boundary,
            ],
            supersedes_receipt_id: None,
            scope: Some(scope),
            outcome: ErasureAttemptOutcome::PartiallyCompleted,
            erased_classes: Some(Vec::new()),
            verification_linkage: Some(
                arkret_models_kernel::governance::erasure::ErasureVerificationLinkage {
                    retained_digests: None,
                    commit_inclusion: Some(arkret_wire::CommittedEventRef {
                        event_id: redaction.event.event_id.clone(),
                        commit_id: redaction.commit.commit_id.clone(),
                        stream_ref: redaction.commit.stream_ref.clone(),
                        stream_position: redaction.commit.stream_position,
                    }),
                    redaction_authorization_ref: Some(
                        arkret_models_kernel::governance::erasure::ErasureAuthorizationRef::Event(
                            redaction.event.event_id.clone(),
                        ),
                    ),
                },
            ),
            legal_hold_ref: None,
            completed_at: at,
            issued_at: Some(at),
            proofs: Vec::new(),
        },
    };
    sign_package(source, &mut package).await;
    package
}

async fn publish_audit(
    source: &LiveStation,
    previous: &coland_storage::AuthorityCommitTransaction,
    package: &ErasureReceiptPackage,
) -> coland_storage::EventCommitRequest {
    let at = previous.commit.committed_at + jiff::SignedDuration::from_secs(1);
    let mut event = historical_human::ordinary_realm::event_for_actor(
        EventKind::AuditErasureReceipt,
        arkret_wire::ScopeRef::Realm {
            realm_id: previous.event.require_realm_id().expect("Realm fixture"),
        },
        ActorId::service(source.state.service_core_id()),
        serde_json::to_value(&package.receipt).unwrap(),
        at,
    );
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    let (_, method) = source
        .state
        .current_service_receipt_binding()
        .await
        .unwrap();
    let signer = arkret_signatures::Ed25519DetachedJwsSigner::new(
        source.state.station_signing_key().as_ref().clone(),
        method.as_str(),
    );
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    let event = authored.into_event();
    arkret_event_draft::validate_event_for_submit(&event).unwrap();
    let mut request = historical_human::ordinary_realm::request_for_event(previous, event, at);
    seal_service_commit(&mut request.authority_commit.commit, &source.state);
    request.realm_fanout_source = Some(EventAdmissionSubmission::new(
        request.authority_commit.event.clone(),
    ));
    Box::pin(PgEventCommitUnitOfWork::new(source.pool.clone()).commit_event(request.clone()))
        .await
        .unwrap();
    erasure_receipts::persist_issued_package(
        &source.state,
        package,
        &source.state.service_core_id(),
    )
    .await
    .unwrap();
    // Isolate the receipt rail; retained Audit replication keeps its own obligation.
    execute(&source.pool, "UPDATE federation_outbox SET next_attempt_at=next_attempt_at+3600 WHERE endpoint='/_arkret/peer/events' AND state IN ('pending','pending_route')").await;
    request
}

async fn receipt_delivery(
    source: &LiveStation,
    id: &str,
) -> coland_storage::FederationOutboxRecord {
    let rows = source
        .state
        .content_authority()
        .erasure_receipt_deliveries(&source.state.service_core_id(), id)
        .await
        .unwrap();
    assert_eq!(
        rows.len(),
        1,
        "one historical destination, no arbitrary configured peer"
    );
    rows.into_iter().next().unwrap()
}

async fn due(source: &LiveStation, dispatcher: &outbox::FederationDispatcher, id: &str) {
    let row = receipt_delivery(source, id).await;
    execute(
        &source.pool,
        &format!(
            "UPDATE federation_outbox SET next_attempt_at=0 WHERE id='{}'",
            row.id
        ),
    )
    .await;
    Box::pin(dispatcher.run_one_pass()).await.unwrap();
}

#[tokio::test]
async fn signed_origin_without_an_affected_account_cannot_seed_a_status_replica() {
    use arkret_models_kernel::account_status::UnsignedAccountStatusRecord;
    use arkret_models_kernel::objects::account_status::AccountStatus;
    let source = LiveStation::start().await;
    let receiver = LiveStation::start().await;
    install_verified_route(&receiver.state, &source.state).await;
    install_verified_route(&source.state, &receiver.state).await;
    let pcr = coland_test_support::pcr_genesis::PcrGenesisFixture::new(source.state.service_did());
    let (_, method) = source
        .state
        .current_service_receipt_binding()
        .await
        .unwrap();
    let record = arkret_signatures::account_status::sign_account_status_record(
        UnsignedAccountStatusRecord {
            schema: arkret_wire::SchemaId::ACCOUNT_STATUS_RECORD_V1.to_owned(),
            account_authority_id: source.state.service_core_id(),
            account_id: pcr.history.account.clone(),
            principal_control_realm_id: pcr.unit.submission.pcr_realm_id.clone(),
            binding_revision: 1,
            status_sequence: 1,
            previous_account_status_record_id: None,
            status: AccountStatus::Active,
            reason_code: None,
            reason: None,
            issued_at: arkret_canonical::normalize_timestamp_canonical(
                arkret_canonical::Timestamp::now(),
            ),
            expires_at: None,
        },
        method,
        source.state.station_signing_key().as_ref(),
    )
    .unwrap();
    let body =
        arkret_canonical::canonical_json_bytes(&serde_json::json!({"record":record})).unwrap();
    let (status, bytes) = signed_request(
        &source.state,
        &receiver.state,
        "POST",
        "/_arkret/peer/account-status",
        Some(&body),
        "unrelated-foreign-status",
    )
    .await;
    assert_eq!(status, 403, "{}", String::from_utf8_lossy(&bytes));
    assert!(
        receiver
            .state
            .account_lifecycle()
            .current_account_status_record(source.state.service_id(), &pcr.history.account)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn unauthorized_erasure_submission_freezes_only_its_request_and_hides_receipt() {
    let source = LiveStation::start().await;
    let receiver = LiveStation::start().await;
    install_verified_route(&receiver.state, &source.state).await;
    install_verified_route(&source.state, &receiver.state).await;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let receipt_id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
    let event_id =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [67; 32]);
    let mut package = ErasureReceiptPackage {
        receipt: ErasureReceipt {
            schema: ErasureReceipt::SCHEMA.into(),
            receipt_id: receipt_id.clone(),
            trigger: ErasureTrigger::Event {
                event_id: event_id.clone(),
            },
            issuer_id: receiver.state.service_core_id(),
            subject: ErasureSubject {
                kind: ErasureSubjectKind::Event,
                subject_ref: event_id.to_string(),
            },
            applicable_storage_boundaries: vec![ErasureStorageBoundary::ProjectionStore],
            supersedes_receipt_id: None,
            scope: Some(ErasureScope {
                storage_boundary: ErasureStorageBoundary::ProjectionStore,
                realm_id: Some(arkret_wire::RealmId::from_event_id(&event_id)),
                target_refs: None,
                retention_policy_id: None,
                service_scope: None,
            }),
            outcome: ErasureAttemptOutcome::PartiallyCompleted,
            erased_classes: Some(vec![]),
            verification_linkage: None,
            legal_hold_ref: None,
            completed_at: at,
            issued_at: Some(at),
            proofs: vec![],
        },
    };
    sign_package(&receiver.state, &mut package).await;
    let mut tampered = package.clone();
    tampered.receipt.proofs[0].signature = arkret_canonical::base64url_encode([0_u8; 64]);
    assert!(
        erasure_receipts::persist_issued_package(
            &receiver.state,
            &tampered,
            &source.state.service_core_id(),
        )
        .await
        .is_err()
    );
    let body = arkret_canonical::canonical_json_bytes(&package).unwrap();
    let endpoint = outbox::ERASURE_RECEIPT_ENDPOINT;
    let key = "foreign-erasure-issuer";
    let mut first = None;
    for _ in 0..2 {
        let (status, bytes) = signed_request(
            &source.state,
            &receiver.state,
            "POST",
            endpoint,
            Some(&body),
            key,
        )
        .await;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"status":"rejected","receipt_id":receipt_id,"reason_code":"erasure_receipt_authority_invalid"})
        );
        assert_eq!(&bytes, first.get_or_insert_with(|| bytes.clone()));
    }
    let frozen = snapshot(&receiver.pool).await;
    let slots = frozen["idempotency_keys"].as_array().unwrap();
    assert!(slots.iter().any(|slot| slot["idempotency_key"] == key));
    assert!(!slots.iter().any(|slot| {
        slot["idempotency_key"]
            .as_str()
            .unwrap()
            .starts_with("erasure-receipt:lookup:")
    }));
    package.receipt.receipt_id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
    sign_package(&receiver.state, &mut package).await;
    let changed = arkret_canonical::canonical_json_bytes(&package).unwrap();
    let (status, _) = signed_request(
        &source.state,
        &receiver.state,
        "POST",
        endpoint,
        Some(&changed),
        key,
    )
    .await;
    assert_eq!(status, 409);
    let issuer = receiver.state.service_core_id();
    for (suffix, expected) in [
        (String::new(), 400),
        ("?issuer_id=invalid".into(), 400),
        (format!("?issuer_id={issuer}&issuer_id={issuer}"), 400),
        (format!("?issuer_id={issuer}"), 404),
    ] {
        let (status, bytes) = signed_request(
            &source.state,
            &receiver.state,
            "GET",
            &format!("{endpoint}/{receipt_id}{suffix}"),
            None,
            "read-secret",
        )
        .await;
        assert_eq!(status, expected, "{}", String::from_utf8_lossy(&bytes));
    }
    assert_eq!(snapshot(&receiver.pool).await, frozen);
}

#[tokio::test]
async fn departed_leave_holder_receives_independent_signed_erasure_receipt() {
    Box::pin(run(Some("leave"), None)).await;
}
#[tokio::test]
async fn departed_ban_holder_receives_independent_signed_erasure_receipt() {
    Box::pin(run(Some("ban"), None)).await;
}
#[tokio::test]
async fn terminal_holder_receives_independent_signed_erasure_receipt() {
    Box::pin(run(None, None)).await;
}

async fn run(departure: Option<&str>, empty_policy: Option<&std::path::Path>) {
    let source = LiveStation::start_with_receipts(None, empty_policy).await;
    let fault = Arc::new(AtomicU8::new(1));
    let receiver = LiveStation::start_with_receipts(Some(fault.clone()), None).await;
    let outsider = LiveStation::start().await;
    install_verified_route(&source.state, &receiver.state).await;
    crate::state::test_station_routes::install_peers(
        &receiver.state,
        &[&source.state, &outsider.state],
    )
    .await;
    let owner = Box::pin(admitted_owner(&source, &receiver)).await;
    let member = Box::pin(historical_human::HumanFixture::new(
        &receiver.pool,
        receiver.state.service_did(),
    ))
    .await;
    register_local_account(&receiver.pool, &member).await;
    let actor = ActorId::account(member.pcr.history.account.clone());
    let mut join = Box::pin(foreign_request(
        &receiver.state,
        &member,
        &owner,
        owner.unit.transactions.last().unwrap(),
        EventKind::MemberState,
        serde_json::json!({"realm_id":owner.unit.transactions[0].event.require_realm_id().unwrap(),
            "member_actor_id":actor,"membership":"join","reason":"independent erasure holder"}),
    ))
    .await;
    seal_service_commit(&mut join.authority_commit.commit, &source.state);
    let uow = PgEventCommitUnitOfWork::new(source.pool.clone());
    Box::pin(uow.commit_event(join.clone())).await.unwrap();
    Box::pin(install_opening_anchor(&source, &receiver, &member, &join)).await;
    let dispatcher = outbox::FederationDispatcher::new(source.state.clone());
    Box::pin(dispatch_due(
        &dispatcher,
        &source,
        &join.authority_commit.commit.commit_id,
    ))
    .await;
    let strand = owner_candidate(
        &owner,
        &source.state,
        &join.authority_commit,
        EventKind::StrandCreate,
        serde_json::json!({"object":{"schema":"ak.schema.strand.v1","realm_id":join.authority_commit.event.require_realm_id().unwrap(),
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},"metadata":{"title":"Receipt holder history"},
            "state":"active","created_by":owner.unit.transactions[0].event.actor_id,"created_at":arkret_canonical::format_timestamp_canonical(join.authority_commit.commit.committed_at)}}),
    );
    Box::pin(uow.commit_event(strand.clone())).await.unwrap();
    Box::pin(dispatch_due(
        &dispatcher,
        &source,
        &strand.authority_commit.commit.commit_id,
    ))
    .await;
    let strand_id = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let message = owner_candidate(
        &owner,
        &source.state,
        &strand.authority_commit,
        EventKind::MessageCreate,
        historical_human::ordinary_realm::message_payload(
            &strand_id,
            "receipt rail retained holder sample",
        ),
    );
    Box::pin(uow.commit_event(message.clone())).await.unwrap();
    Box::pin(dispatch_due(
        &dispatcher,
        &source,
        &message.authority_commit.commit.commit_id,
    ))
    .await;
    let redaction = owner_candidate(
        &owner,
        &source.state,
        &message.authority_commit,
        EventKind::MessageRedact,
        serde_json::json!({"message_id":arkret_wire::MessageId::from_event_id(&message.authority_commit.event.event_id),"reason":"independent erasure authorization"}),
    );
    Box::pin(uow.commit_event(redaction.clone())).await.unwrap();
    Box::pin(dispatch_due(
        &dispatcher,
        &source,
        &redaction.authority_commit.commit.commit_id,
    ))
    .await;
    let mut previous = redaction.authority_commit.clone();
    if let Some(membership) = departure {
        let terminating = owner_candidate(
            &owner,
            &source.state,
            &previous,
            EventKind::MemberState,
            serde_json::json!({"realm_id":previous.event.require_realm_id().unwrap(),"member_actor_id":actor,"membership":membership,"reason":"last hosted holder leaves"}),
        );
        Box::pin(uow.commit_event(terminating.clone()))
            .await
            .unwrap();
        Box::pin(dispatch_due(
            &dispatcher,
            &source,
            &terminating.authority_commit.commit.commit_id,
        ))
        .await;
        previous = terminating.authority_commit;
        assert_eq!(
            receiver
                .state
                .authority_commits()
                .replica_stream_has_hosted_member(
                    &previous.commit.stream_ref,
                    &receiver.state.service_core_id()
                )
                .await
                .unwrap(),
            Some(false)
        );
    }
    let terminal = owner_candidate(
        &owner,
        &source.state,
        &previous,
        EventKind::RealmTombstone,
        arkret_models_kernel::governance::realm_lifecycle::RealmTombstonePayload::new(
            None,
            "ak:realm:ASR8x2N1qyfyy6I-eob3l-FNhx4FPBTyMJrIfifkksgW"
                .parse()
                .unwrap(),
            "independent receipt follows lifecycle",
        )
        .to_value()
        .unwrap(),
    );
    Box::pin(uow.commit_event(terminal.clone())).await.unwrap();
    if departure.is_some() {
        assert!(
            source
                .state
                .federation()
                .deliveries_for_event(terminal.authority_commit.event.event_id.as_str())
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            receiver
                .state
                .authority_commits()
                .committed_event(&terminal.authority_commit.event.event_id)
                .await
                .unwrap()
                .is_none()
        );
    } else {
        Box::pin(dispatch_due(
            &dispatcher,
            &source,
            &terminal.authority_commit.commit.commit_id,
        ))
        .await;
    }
    // Peer replication schedules a background scan of the governing stream.
    // Settle it before publishing the Audit: delaying its outbox alone cannot
    // stop that scan from pulling a new tail into the receipt-only snapshot.
    crate::state::replica_anchor::wait_for_converge_stream(
        &receiver.state,
        &terminal.authority_commit.commit.stream_ref,
    )
    .await;
    let package = package(
        &source.state,
        &message.authority_commit,
        &redaction.authority_commit,
    )
    .await;
    let audit = Box::pin(publish_audit(&source, &terminal.authority_commit, &package)).await;
    assert_eq!(
        source
            .state
            .authority_commits()
            .committed_event(&audit.authority_commit.event.event_id)
            .await
            .unwrap()
            .unwrap()
            .event,
        audit.authority_commit.event
    );
    crate::routing::identity::account::lifecycle::fanout_erasure_receipt(
        &source.state,
        &package,
        None,
    )
    .await
    .unwrap();
    let frozen = receipt_delivery(&source, &package.receipt.receipt_id).await;
    let holders = source
        .state
        .content_authority()
        .historical_content_holders_for_actor(&ActorId::account(owner.pcr.history.account.clone()))
        .await
        .unwrap();
    assert_eq!(holders, vec![receiver.state.service_core_id()]);
    let same_principal_elsewhere = arkret_wire::AccountId::new(
        owner.pcr.history.account.principal_id.clone(),
        outsider.state.service_core_id(),
    );
    assert!(
        source
            .state
            .content_authority()
            .historical_content_holders_for_actor(&ActorId::account(same_principal_elsewhere))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(frozen.peer_id, receiver.state.service_core_id());
    assert!(frozen.realm_fanout.is_none());
    assert_eq!(
        frozen.payload_json,
        arkret_canonical::canonical_json_string(&package.clone()).unwrap()
    );
    let before = terminal_persistent_rows(&receiver.pool).await;
    if let Some(path) = empty_policy {
        Box::pin(empty_feedback::verify(
            &source, &receiver, &outsider, &package, path,
        ))
        .await;
        return;
    }
    let before_receipt = snapshot(&receiver.pool).await;
    execute(&receiver.pool, &format!("CREATE FUNCTION fail_receipt_response() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.idempotency_key='{}' THEN RAISE EXCEPTION 'test-owned receipt response fault'; END IF; RETURN NEW; END $$", frozen.idempotency_key)).await;
    execute(&receiver.pool, "CREATE TRIGGER fail_receipt_response BEFORE INSERT ON idempotency_keys FOR EACH ROW EXECUTE FUNCTION fail_receipt_response()").await;
    Box::pin(due(&source, &dispatcher, &package.receipt.receipt_id)).await;
    let pending = receipt_delivery(&source, &package.receipt.receipt_id).await;
    assert_eq!(
        pending.state,
        coland_storage::FederationOutboxState::Pending
    );
    assert_eq!(pending.last_http_status, Some(500));
    assert_eq!(
        snapshot(&receiver.pool).await,
        before_receipt,
        "lookup and response must roll back together"
    );
    execute(
        &receiver.pool,
        "DROP TRIGGER fail_receipt_response ON idempotency_keys",
    )
    .await;
    execute(&receiver.pool, "DROP FUNCTION fail_receipt_response()").await;
    fault.store(0, Ordering::SeqCst);
    // Competing unconfirmed sends must return the one actually landed response.
    let (first, second) = tokio::join!(
        signed_request(
            &source.state,
            &receiver.state,
            "POST",
            outbox::ERASURE_RECEIPT_ENDPOINT,
            Some(frozen.payload_json.as_bytes()),
            &frozen.idempotency_key
        ),
        signed_request(
            &source.state,
            &receiver.state,
            "POST",
            outbox::ERASURE_RECEIPT_ENDPOINT,
            Some(frozen.payload_json.as_bytes()),
            &frozen.idempotency_key
        )
    );
    assert_eq!(first.0, 200);
    assert_eq!(
        second, first,
        "concurrent first acknowledgement must be byte-identical"
    );
    for mode in [1, 2, 3, 4, 6] {
        fault.store(mode, Ordering::SeqCst);
        Box::pin(due(&source, &dispatcher, &package.receipt.receipt_id)).await;
        let pending = receipt_delivery(&source, &package.receipt.receipt_id).await;
        assert_eq!(
            pending.state,
            coland_storage::FederationOutboxState::Pending
        );
        assert_eq!(pending.last_http_status, Some(200));
        assert!(
            pending
                .last_response_excerpt
                .as_ref()
                .unwrap()
                .contains("erasure_acknowledgement_invalid")
        );
        assert_eq!(pending.semantic_attempts, 0);
        assert_eq!(pending.idempotency_key, frozen.idempotency_key);
        assert_eq!(pending.payload_json, frozen.payload_json);
    }
    fault.store(0, Ordering::SeqCst);
    Box::pin(due(&source, &dispatcher, &package.receipt.receipt_id)).await;
    let delivered = receipt_delivery(&source, &package.receipt.receipt_id).await;
    assert_eq!(
        delivered.state,
        coland_storage::FederationOutboxState::Delivered
    );
    assert_eq!(delivered.attempts, 7);
    assert_eq!(delivered.idempotency_key, frozen.idempotency_key);
    assert_eq!(delivered.payload_json, frozen.payload_json);
    assert_eq!(
        terminal_persistent_rows(&receiver.pool).await,
        before,
        "receipt cannot create Realm acceptance or live effects"
    );
    let ack_text = delivered.last_response_excerpt.as_ref().unwrap();
    let ErasureReceiptSubmitResponseBody::Accepted(ack) = erasure_receipts::verify_acknowledgement(
        &source.state,
        &package,
        &receiver.state.service_core_id(),
        ack_text,
    )
    .unwrap() else {
        panic!("the original receipt was not accepted")
    };
    let accepted = snapshot(&receiver.pool).await;
    for _ in 0..2 {
        let (status, bytes) = signed_request(
            &source.state,
            &receiver.state,
            "POST",
            outbox::ERASURE_RECEIPT_ENDPOINT,
            Some(frozen.payload_json.as_bytes()),
            &frozen.idempotency_key,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(std::str::from_utf8(&bytes).unwrap(), ack_text);
        let replay: ErasureReceiptSubmitResponseBody = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            replay,
            ErasureReceiptSubmitResponseBody::Accepted(ack.clone())
        );
        assert_eq!(snapshot(&receiver.pool).await, accepted);
    }
    let request = package.clone();
    let mut different = package.clone();
    different.receipt.scope.as_mut().unwrap().service_scope =
        Some("changed receipt boundary".into());
    sign_package(&source.state, &mut different).await;
    for key in [&frozen.idempotency_key, "another-key-same-receipt"] {
        let bytes = arkret_canonical::canonical_json_bytes(&different.clone()).unwrap();
        let (status, answer) = signed_request(
            &source.state,
            &receiver.state,
            "POST",
            outbox::ERASURE_RECEIPT_ENDPOINT,
            Some(&bytes),
            key,
        )
        .await;
        assert_eq!(status, 409, "{}", String::from_utf8_lossy(&answer));
        assert_eq!(snapshot(&receiver.pool).await, accepted);
    }
    let mut invalids = Vec::new();
    let mut stub = serde_json::to_value(&request).unwrap();
    stub["retained_stub"]["receipt_id"] =
        serde_json::json!(format!("ak:receipt:{}", uuid::Uuid::now_v7()));
    invalids.push((stub, 422));
    let mut tampered = serde_json::to_value(&request).unwrap();
    tampered["verification_linkage"]["redaction_authorization_ref"] =
        serde_json::json!(format!("ak:receipt:{}", uuid::Uuid::now_v7()));
    invalids.push((tampered, 422));
    let mut incomplete = serde_json::to_value(&request).unwrap();
    incomplete["verification_linkage"]["commit_inclusion"]
        .as_object_mut()
        .unwrap()
        .remove("stream_position");
    invalids.push((incomplete, 422));
    let mut proof = serde_json::to_value(&request).unwrap();
    proof["proofs"][0]["signature"] = serde_json::json!("forged");
    invalids.push((proof, 422));
    let mut extra = serde_json::to_value(&request).unwrap();
    extra["undocumented"] = serde_json::json!(true);
    invalids.push((extra, 422));
    let mut repeated = serde_json::to_value(&request).unwrap();
    repeated["applicable_storage_boundaries"] =
        serde_json::json!(["service_defined", "service_defined"]);
    invalids.push((repeated, 422));
    for (index, (invalid, expected_status)) in invalids.into_iter().enumerate() {
        let bytes = arkret_canonical::canonical_json_bytes(&invalid).unwrap();
        let (status, answer) = signed_request(
            &source.state,
            &receiver.state,
            "POST",
            outbox::ERASURE_RECEIPT_ENDPOINT,
            Some(&bytes),
            &format!("invalid-receipt-{index}"),
        )
        .await;
        assert_eq!(
            status,
            expected_status,
            "{}",
            String::from_utf8_lossy(&answer)
        );
        assert_eq!(snapshot(&receiver.pool).await, accepted);
    }
    for index in 0..6 {
        let mut invalid = package.clone();
        let receipt = &mut invalid.receipt;
        receipt.receipt_id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
        match index {
            0 => receipt.applicable_storage_boundaries.reverse(),
            1 => {
                receipt.applicable_storage_boundaries =
                    vec![ErasureStorageBoundary::ProjectionStore]
            }
            2 => receipt.supersedes_receipt_id = Some(receipt.receipt_id.clone()),
            // Valid types, fresh receipt and a genuine issuer signature. Only
            // comparison to the accepted original can reject these links.
            3 => {
                receipt
                    .verification_linkage
                    .as_mut()
                    .unwrap()
                    .redaction_authorization_ref = Some(
                    arkret_models_kernel::governance::erasure::ErasureAuthorizationRef::Event(
                        arkret_wire::EventId::from_digest(
                            arkret_canonical::DigestSuite::Sha256,
                            [0x67; 32],
                        ),
                    ),
                );
            }
            4 => {
                receipt
                    .verification_linkage
                    .as_mut()
                    .unwrap()
                    .commit_inclusion
                    .as_mut()
                    .unwrap()
                    .stream_position += 1;
            }
            _ => {
                receipt.applicable_storage_boundaries.clear();
                receipt.outcome = ErasureAttemptOutcome::NoApplicableBoundaries;
                receipt.scope = None;
                receipt.erased_classes = None;
                receipt.verification_linkage = None;
            }
        }
        sign_schema_valid_package(&source.state, &mut invalid).await;
        let request = arkret_canonical::canonical_json_bytes(&invalid).unwrap();
        let mut first = None;
        for _ in 0..2 {
            let (status, body) = signed_request(
                &source.state,
                &receiver.state,
                "POST",
                outbox::ERASURE_RECEIPT_ENDPOINT,
                Some(&request),
                &format!("evidence-conflict-{index}"),
            )
            .await;
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
            let rejection: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(rejection["status"], "rejected");
            assert_eq!(rejection["reason_code"], "erasure_receipt_proof_invalid");
            assert_eq!(&body, first.get_or_insert_with(|| body.clone()));
        }
        let (status, _) = signed_request(
            &source.state,
            &receiver.state,
            "GET",
            &format!(
                "{}/{}?issuer_id={}",
                outbox::ERASURE_RECEIPT_ENDPOINT,
                invalid.receipt.receipt_id,
                invalid.receipt.issuer_id
            ),
            None,
            "read-rejected",
        )
        .await;
        assert_eq!(status, 404);
    }
    let mut bad_signature = package.clone();
    bad_signature.receipt.receipt_id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
    let invalid_bytes = arkret_canonical::canonical_json_bytes(&bad_signature).unwrap();
    for (caller, payload, reason) in [
        (
            &outsider.state,
            frozen.payload_json.as_bytes(),
            "erasure_receipt_authority_invalid",
        ),
        (
            &source.state,
            invalid_bytes.as_slice(),
            "erasure_receipt_proof_invalid",
        ),
    ] {
        let mut first = None;
        for _ in 0..2 {
            let (status, bytes) = signed_request(
                caller,
                &receiver.state,
                "POST",
                outbox::ERASURE_RECEIPT_ENDPOINT,
                Some(payload),
                "rejected-receipt",
            )
            .await;
            assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
            let outcome: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(outcome["status"], "rejected");
            assert_eq!(outcome["reason_code"], reason);
            assert_eq!(&bytes, first.get_or_insert_with(|| bytes.clone()));
        }
    }
    let (status, bytes) = signed_request(
        &source.state,
        &receiver.state,
        "POST",
        outbox::ERASURE_RECEIPT_ENDPOINT,
        Some(frozen.payload_json.as_bytes()),
        "duplicate-with-fresh-key",
    )
    .await;
    assert_eq!(status, 200);
    let duplicate: ErasureReceiptSubmitResponseBody = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        duplicate,
        ErasureReceiptSubmitResponseBody::Accepted(ErasureReceiptAcceptance {
            status: ErasureReceiptAcceptanceStatus::Duplicate,
            receipt_id: package.receipt.receipt_id.clone(),
        })
    );
    let accepted = snapshot(&receiver.pool).await;
    let path = format!(
        "{}/{}?issuer_id={}",
        outbox::ERASURE_RECEIPT_ENDPOINT,
        package.receipt.receipt_id,
        package.receipt.issuer_id,
    );
    let (status, _) = signed_request(
        &source.state,
        &receiver.state,
        "GET",
        path.split_once('?').unwrap().0,
        None,
        "missing-issuer",
    )
    .await;
    assert_eq!(status, 400);
    let (status, bytes) = signed_request(
        &source.state,
        &receiver.state,
        "GET",
        &path,
        None,
        "get-package",
    )
    .await;
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&bytes));
    assert_eq!(
        serde_json::from_slice::<ErasureReceiptPackage>(&bytes).unwrap(),
        package
    );
    for path in [
        &path,
        &format!(
            "{}/ak:receipt:{}?issuer_id={}",
            outbox::ERASURE_RECEIPT_ENDPOINT,
            uuid::Uuid::now_v7(),
            package.receipt.issuer_id
        ),
    ] {
        let (status, answer) = signed_request(
            &outsider.state,
            &receiver.state,
            "GET",
            path,
            None,
            "hidden-package",
        )
        .await;
        assert_eq!(status, 404, "{}", String::from_utf8_lossy(&answer));
    }
    assert_eq!(snapshot(&receiver.pool).await, accepted);
    let mut feedback = package.clone();
    // The same UUID in the feedback issuer's partition is independent.
    assert_eq!(feedback.receipt.receipt_id, package.receipt.receipt_id);
    feedback.receipt.issuer_id = receiver.state.service_core_id();
    feedback.receipt.completed_at += jiff::SignedDuration::from_millis(1);
    feedback.receipt.issued_at = Some(feedback.receipt.completed_at);
    sign_package(&receiver.state, &mut feedback).await;
    let body = arkret_canonical::canonical_json_string(&feedback.clone()).unwrap();
    let source_before_feedback = terminal_persistent_rows(&source.pool).await;
    outbox::enqueue_outbound(
        &receiver.state,
        &source.state.config().public_base_url,
        source.state.service_id(),
        outbox::ERASURE_RECEIPT_ENDPOINT,
        &format!("ak:outbox:erasure-receipt:{}", feedback.receipt.receipt_id),
        &body,
    )
    .await
    .unwrap();
    let reply_dispatcher = outbox::FederationDispatcher::new(receiver.state.clone());
    Box::pin(reply_dispatcher.run_one_pass()).await.unwrap();
    let reply = receipt_delivery(&receiver, &feedback.receipt.receipt_id).await;
    assert_eq!(
        reply.state,
        coland_storage::FederationOutboxState::Delivered
    );
    assert_eq!(reply.peer_id, source.state.service_core_id());
    assert_eq!(reply.endpoint, outbox::ERASURE_RECEIPT_ENDPOINT);
    assert_eq!(reply.payload_json, body);
    assert_eq!(reply.attempts, 1);
    assert_eq!(reply.semantic_attempts, 0);
    assert!(reply.realm_fanout.is_none());
    assert!(matches!(
        erasure_receipts::verify_acknowledgement(
            &receiver.state,
            &feedback,
            &source.state.service_core_id(),
            reply.last_response_excerpt.as_ref().unwrap(),
        )
        .unwrap(),
        ErasureReceiptSubmitResponseBody::Accepted(_)
    ));
    let mut after_feedback = terminal_persistent_rows(&receiver.pool).await;
    let rows = after_feedback["federation_outbox"].as_array_mut().unwrap();
    assert_eq!(rows.iter().filter(|row| row["id"] == reply.id).count(), 1);
    rows.retain(|row| row["id"] != reply.id);
    assert_eq!(
        after_feedback, before,
        "only the explicit feedback intent may change"
    );
    assert_eq!(
        terminal_persistent_rows(&source.pool).await,
        source_before_feedback
    );

    let mut outstanding = package.clone();
    outstanding.receipt.receipt_id = format!("ak:receipt:{}", uuid::Uuid::now_v7());
    outstanding.receipt.scope.as_mut().unwrap().storage_boundary =
        ErasureStorageBoundary::ProjectionStore;
    outstanding.receipt.scope.as_mut().unwrap().service_scope =
        Some("separate unacknowledged receipt boundary".into());
    sign_package(&source.state, &mut outstanding).await;
    Box::pin(publish_audit(
        &source,
        &audit.authority_commit,
        &outstanding,
    ))
    .await;
    crate::routing::identity::account::lifecycle::fanout_erasure_receipt(
        &source.state,
        &outstanding,
        None,
    )
    .await
    .unwrap();
    let pending = receipt_delivery(&source, &outstanding.receipt.receipt_id).await;
    execute(
        &source.pool,
        &format!(
            "UPDATE federation_outbox SET attempts={},next_attempt_at=0 WHERE id='{}'",
            outbox::MAX_ATTEMPTS,
            pending.id
        ),
    )
    .await;
    fault.store(1, Ordering::SeqCst);
    Box::pin(dispatcher.run_one_pass()).await.unwrap();
    let pending = receipt_delivery(&source, &outstanding.receipt.receipt_id).await;
    assert_eq!(
        pending.state,
        coland_storage::FederationOutboxState::Pending
    );
    assert_eq!(
        pending.attempts,
        outbox::MAX_ATTEMPTS + 1,
        "receipt retry lasts through its own propagation window"
    );
    assert_eq!(
        pending.payload_json,
        arkret_canonical::canonical_json_string(&outstanding.clone()).unwrap()
    );
    execute(
        &source.pool,
        &format!(
            "UPDATE federation_outbox SET created_at=created_at-{},next_attempt_at=0 WHERE id='{}'",
            7 * 24 * 60 * 60 + 1,
            pending.id
        ),
    )
    .await;
    Box::pin(dispatcher.run_one_pass()).await.unwrap();
    let late = receipt_delivery(&source, &outstanding.receipt.receipt_id).await;
    assert_eq!(late.state, coland_storage::FederationOutboxState::Pending);
    assert_eq!(
        late.attempts,
        pending.attempts + 1,
        "a feedback timeout cannot retire delivery"
    );
    assert_eq!(late.idempotency_key, pending.idempotency_key);
    assert_eq!(late.payload_json, pending.payload_json);
    assert!(late.next_attempt_at > late.created_at + 7 * 24 * 60 * 60);

    fault.store(5, Ordering::SeqCst);
    Box::pin(due(&source, &dispatcher, &outstanding.receipt.receipt_id)).await;
    let rejected = receipt_delivery(&source, &outstanding.receipt.receipt_id).await;
    assert_eq!(
        rejected.state,
        coland_storage::FederationOutboxState::DeadLettered
    );
    assert_eq!(
        rejected.last_error_code.as_deref(),
        Some("quarantined_rejected")
    );
    assert_eq!(rejected.idempotency_key, pending.idempotency_key);
    assert_eq!(rejected.payload_json, pending.payload_json);
    assert!(
        rejected
            .last_response_excerpt
            .as_deref()
            .unwrap()
            .contains("erasure_receipt_proof_invalid")
    );
    fault.store(0, Ordering::SeqCst);
    Box::pin(dispatcher.run_one_pass()).await.unwrap();
    assert_eq!(
        receipt_delivery(&source, &outstanding.receipt.receipt_id)
            .await
            .attempts,
        rejected.attempts
    );
    eprintln!(
        "[erasure-rail] departure={departure:?} actual_tls_stations=3 source_audit_committed=1 historical_holder=1 atomic_response_lookup_rollback=1 concurrent_first_ack_identical=2 invalid_2xx_keeps_original_intent=5 signed_acknowledgement_verified=1 duplicate_zero_writes=2 conflicting_or_invalid_package_zero_writes=7 evidence_conflict_replays=4 exact_lookup_and_hidden_404=1 no_realm_acceptance_effects=1 partial_feedback_failed=1 late_transport_preserved=1 rejected_quarantined=1 no_physical_completion_claim=1"
    );
}

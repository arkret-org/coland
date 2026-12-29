use super::*;

pub(super) async fn owned_consumer_blob_scenario(policy_deny: bool) {
    let fixture = boxed_owned_consumer_fixture(1).await;
    let http = Box::pin(owned_consumer_http_fixture(&fixture)).await;
    let original = b"physical accepted attachment bytes, never logged";
    let (reference, source) = Box::pin(owned_consumer_blob_source(&fixture, &http, original)).await;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "realm_id",
            source
                .event
                .require_realm_id()
                .expect("Realm fixture")
                .as_str(),
        )
        .append_pair("purpose", "message_attachment")
        .finish();
    let path = format!("/_arkret/self/blobs/{}?{query}", reference.as_str());
    for (head, range) in [(false, None), (true, None), (false, Some("bytes=2-8"))] {
        let mut response =
            Box::pin(owned_consumer_http_blob_request(&http, &path, head, range)).await;
        owned_consumer_assert_http_status(
            &mut response,
            if range.is_some() {
                salvo::http::StatusCode::PARTIAL_CONTENT
            } else {
                salvo::http::StatusCode::OK
            },
            "blob_get_head_range_positive",
        )
        .await;
        let expected = if range.is_some() {
            &original[2..=8]
        } else {
            original.as_slice()
        };
        assert_eq!(
            response.headers().get("content-length").unwrap(),
            expected.len().to_string().as_str()
        );
        let bytes = owned_consumer_take_response_bytes(&mut response)
            .await
            .unwrap();
        assert!(if head {
            bytes.is_empty()
        } else {
            bytes.as_ref() == expected
        });
    }
    let at = source.commit.committed_at + jiff::SignedDuration::from_millis(1);
    let changed = if policy_deny {
        Box::pin(owned_consumer_policy_event(&fixture, &source, "deny", None)).await
    } else {
        Box::pin(ordinary_realm::source_request(&fixture.pool,
            ordinary_realm::next_request_for_actor(&source,EventKind::MemberState,
                arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
                serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
                    "membership":"leave"}),at))).await
    };
    fixture_commit_step(&fixture.pool, changed).await.unwrap();
    let before = owned_consumer_footprint(
        &fixture.pool,
        &source.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    for (head, range) in [(false, None), (true, None), (false, Some("bytes=2-8"))] {
        let mut response =
            Box::pin(owned_consumer_http_blob_request(&http, &path, head, range)).await;
        assert_eq!(
            response.status_code,
            Some(salvo::http::StatusCode::NOT_FOUND)
        );
        for protected in [
            "digest",
            "content-range",
            "content-disposition",
            "accept-ranges",
        ] {
            assert!(response.headers().get(protected).is_none());
        }
        if head {
            assert!(
                owned_consumer_take_response_bytes(&mut response)
                    .await
                    .unwrap()
                    .is_empty()
            );
        } else {
            let problem = owned_consumer_take_response_json::<arkret_wire::Problem>(&mut response)
                .await
                .unwrap();
            assert_eq!(
                problem.error_code(),
                Some(arkret_wire::error_codes::ErrorCode::NotFound)
            );
        }
        assert!(
            before
                == owned_consumer_footprint(
                    &fixture.pool,
                    &source.event.require_realm_id().expect("Realm fixture")
                )
                .await
        );
    }
}

// A physical HTTP response owns the original PostgreSQL delivery guard until
// its body completes. Confirm a real competing current writer is lock-waiting,
// then release the original body normally; no synthesized current rows.
pub(super) async fn owned_consumer_blob_held_writer_scenario() {
    use diesel::sql_types::BigInt;
    use diesel_async::RunQueryDsl;
    #[derive(diesel::QueryableByName)]
    struct Pid {
        #[diesel(sql_type=BigInt)]
        number: i64,
    }
    let fixture = boxed_owned_consumer_fixture(1).await;
    let http = Box::pin(owned_consumer_http_fixture(&fixture)).await;
    let original = b"attachment body held by original delivery transaction";
    let (reference, source) = Box::pin(owned_consumer_blob_source(&fixture, &http, original)).await;
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair(
            "realm_id",
            source
                .event
                .require_realm_id()
                .expect("Realm fixture")
                .as_str(),
        )
        .append_pair("purpose", "message_attachment")
        .finish();
    let path = format!("/_arkret/self/blobs/{}?{query}", reference.as_str());
    let leave=Box::pin(ordinary_realm::source_request(&fixture.pool,
        ordinary_realm::next_request_for_actor(&source,EventKind::MemberState,
            arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
            serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
                "membership":"leave"}),source.commit.committed_at+jiff::SignedDuration::from_millis(1)))).await;
    let mut response = Box::pin(owned_consumer_http_blob_request(&http, &path, false, None)).await;
    owned_consumer_assert_http_status(
        &mut response,
        salvo::http::StatusCode::OK,
        "blob_held_writer_positive",
    )
    .await;
    let mut conn = fixture.pool.get().await.unwrap();
    let holders=diesel::sql_query("SELECT DISTINCT pid::bigint AS number FROM pg_locks WHERE locktype='advisory' AND granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database())")
        .load::<Pid>(&mut *conn).await.unwrap();
    assert!(
        !holders.is_empty(),
        "response must hold a real delivery advisory cut"
    );
    let writer_pool = fixture.pool.clone();
    let writer = tokio::spawn(async move { fixture_commit_step(&writer_pool, leave).await });
    // Own the original writer's cancellation through its complete lifecycle.
    struct Cancel(tokio::task::AbortHandle);
    impl Drop for Cancel {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _cancel = Cancel(writer.abort_handle());
    tokio::time::timeout(std::time::Duration::from_secs(5),async {
        loop {
            let mut blocked=false;
            for holder in &holders {
                // Both the delivery and the writer acquire the original Realm
                // row cut before the later PCR/AA advisory locks. Observe that
                // exact FOR UPDATE wait, not a later lock the writer cannot
                // reach until this physical body releases its original guard.
                let waiting=diesel::sql_query("SELECT COUNT(*)::bigint AS number FROM pg_stat_activity s WHERE $1::bigint::integer=ANY(pg_blocking_pids(s.pid)) AND s.wait_event_type='Lock' AND s.query LIKE '%FROM realm_authorities WHERE realm_id=$1 FOR UPDATE%' AND EXISTS(SELECT 1 FROM pg_locks l WHERE l.pid=s.pid AND l.locktype IN ('tuple','transactionid') AND NOT l.granted)")
                    .bind::<BigInt,_>(holder.number).get_result::<Pid>(&mut *conn).await.unwrap();
                blocked|=waiting.number>0;
            }
            if blocked {break;}
            assert!(!writer.is_finished(),"current writer cannot commit before physical handoff releases its cut");
            tokio::task::yield_now().await;
        }
    }).await.expect("actual writer reached held delivery lock");
    assert!(!writer.is_finished());
    drop(conn);
    let bytes = owned_consumer_take_response_bytes(&mut response)
        .await
        .unwrap();
    assert!(bytes.as_ref() == original);
    writer.await.unwrap().unwrap();
    let before = owned_consumer_footprint(
        &fixture.pool,
        &source.event.require_realm_id().expect("Realm fixture"),
    )
    .await;
    let mut refused = Box::pin(owned_consumer_http_blob_request(&http, &path, false, None)).await;
    assert_eq!(
        refused.status_code,
        Some(salvo::http::StatusCode::NOT_FOUND)
    );
    let problem = owned_consumer_take_response_json::<arkret_wire::Problem>(&mut refused)
        .await
        .unwrap();
    assert_eq!(
        problem.error_code(),
        Some(arkret_wire::error_codes::ErrorCode::NotFound)
    );
    assert!(
        before
            == owned_consumer_footprint(
                &fixture.pool,
                &source.event.require_realm_id().expect("Realm fixture")
            )
            .await
    );
}

pub(super) async fn owned_consumer_device_flow(mut input: Box<OwnedConsumerDeviceFlow>) {
    let controller = &input.principal.history.account;
    if input.continuation {
        let http = Box::pin(owned_consumer_http_for_endpoint(
            &input.pool,
            &input.station,
            controller,
            &input.realm,
            &input.agent,
            &input.endpoint,
            &input.vault,
        ))
        .await;
        // A terminal page has no cursor. Queue both genuine Welcomes
        // before reading the first page so limit=1 requires continuation.
        let later = Box::pin(owned_consumer_queue_later_welcome(&mut input)).await;
        assert!(later.welcome_id != input.delivery.welcome_id);
        assert!(later.effective_scope == input.delivery.effective_scope);
        assert!(later.commit_event_ref != input.delivery.commit_event_ref);
        assert!(later.keypackage_claim_ref != input.delivery.keypackage_claim_ref);
        let cursor = Box::pin(owned_consumer_exact_welcome_cursor(
            &http,
            "/_arkret/self/device-messages?limit=1",
            &input.delivery,
        ))
        .await
        .expect("two visible Welcomes require a continuation cursor");
        let path = format!("/_arkret/self/device-messages?limit=1&cursor={cursor}");
        let later_cursor =
            Box::pin(owned_consumer_exact_welcome_cursor(&http, &path, &later)).await;
        assert!(later_cursor.is_none());
        Box::pin(owned_consumer_device_messages_refusal(
            &input,
            &input.realm,
            &http,
            &path,
            true,
        ))
        .await;
    } else {
        Box::pin(owned_consumer_device_messages_scenario(&input)).await;
    }
}

// Production recipient-private DeviceMessages reads over a real producer-signed
// Welcome from original KeyPackage claim and accepted MLS Add. This does not
// synthesize ACK/consume or pretend an exact-token issuer is normal OAuth.
async fn owned_consumer_device_messages_scenario(input: &OwnedConsumerDeviceFlow) {
    let OwnedConsumerDeviceFlow {
        pool,
        station,
        principal,
        agent,
        endpoint,
        vault,
        delivery: welcome,
        ..
    } = input;
    use arkret_models_kernel::device_messages::{DeviceMessagesGetResponseBody, RecipientDelivery};
    let realm = &input.realm;
    assert!(matches!(
        welcome.effective_scope,
        arkret_wire::ScopeRef::Realm { .. }
    ));
    let controller = &principal.history.account;
    let http = Box::pin(owned_consumer_http_for_endpoint(
        pool, station, controller, realm, agent, endpoint, vault,
    ))
    .await;
    let path = "/_arkret/self/device-messages?limit=100";
    let mut response = Box::pin(owned_consumer_http_get(
        &http,
        path,
        arkret_wire::ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut response,
        salvo::http::StatusCode::OK,
        "owned_consumer_device_messages_scenario",
    )
    .await;
    let actual = owned_consumer_take_response_json::<DeviceMessagesGetResponseBody>(&mut response)
        .await
        .unwrap();
    let welcomes = actual
        .deliveries
        .iter()
        .filter_map(|item| match item {
            RecipientDelivery::MlsWelcome { mls_welcome } => Some(mls_welcome),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(welcomes.len(), 1);
    assert!(
        arkret_canonical::canonical_json_bytes(welcomes[0]).unwrap()
            == arkret_canonical::canonical_json_bytes(welcome).unwrap(),
        "recipient queue exposes exact signed Welcome, not a reconstructed body"
    );
    assert!(
        actual
            .acknowledgement_token
            .as_ref()
            .is_some_and(|token| !token.is_empty())
    );
    assert_eq!(actual.has_more, actual.next_cursor.is_some());
    assert!(
        actual
            .next_cursor
            .as_ref()
            .is_none_or(|cursor| !cursor.is_empty())
    );
    if !input.policy_deny {
        fixture_future(|| pending_http_originals(input, &http)).await;
    }
    Box::pin(owned_consumer_device_messages_refusal(
        input, realm, &http, path, false,
    ))
    .await;
}

async fn owned_consumer_device_messages_refusal(
    input: &OwnedConsumerDeviceFlow,
    realm: &arkret_wire::RealmId,
    http: &OwnedConsumerHttpFixture,
    path: &str,
    require_zero_newcut: bool,
) {
    let OwnedConsumerDeviceFlow {
        pool,
        endpoint,
        realm_template,
        ..
    } = input;
    let controller = &input.principal.history.account;
    let policy_deny = input.policy_deny;
    // Read the actual governing Realm head: MLS sidecar commits are not that
    // stream and cannot be substituted as the next current writer's parent.
    let store = PgAuthorityCommitStore { pool: pool.clone() };
    let stream = arkret_wire::StreamRef::from_scope(
        &arkret_wire::ScopeRef::Realm {
            realm_id: realm.clone(),
        },
        None,
    )
    .unwrap();
    let head = store
        .held_stream_head_commit(&stream)
        .await
        .unwrap()
        .unwrap();
    let mut parent = realm_template.clone();
    parent.event = store
        .committed_event(&head.event_ref)
        .await
        .unwrap()
        .unwrap()
        .event;
    parent.commit = head;
    parent.mls_state = None;
    parent.welcomes.clear();
    if policy_deny {
        Box::pin(commit_agent_management_policy(
            pool, &parent, controller, None, "deny", "deliver",
        ))
        .await;
    } else {
        let leave = Box::pin(ordinary_realm::source_request(
            pool,
            ordinary_realm::next_request_for_actor(
                &parent,
                EventKind::MemberState,
                arkret_wire::ActorId::account(controller.clone()),
                serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(controller.clone()),
                    "membership":"leave"}),
                parent.commit.committed_at + jiff::SignedDuration::from_millis(1),
            ),
        ))
        .await;
        fixture_commit_step(pool, leave).await.unwrap();
    }
    let before = super::welcome_cases::expected_welcome_footprint(
        pool,
        realm,
        &endpoint.pcr_realm_id,
        policy_deny,
    )
    .await;
    // client-sync §10: only the affected Welcomes disappear. The endpoint
    // remains valid, and an empty page must not issue any ACK or cursor.
    let expected_state = if policy_deny {
        "deferred"
    } else {
        "invalidated"
    };
    let expected_count = if require_zero_newcut { 2 } else { 1 };
    let private_before = owned_consumer_private_queue_cut_footprint(
        pool,
        expected_count,
        if policy_deny { "queued" } else { "invalidated" },
    )
    .await;
    let mut response = Box::pin(owned_consumer_http_get(
        http,
        path,
        arkret_wire::ServiceOperationId::SELF_DEVICE_MESSAGES_READ_LIST_V1,
    ))
    .await;
    assert_eq!(response.status_code, Some(salvo::http::StatusCode::OK));
    let page = owned_consumer_take_response_json::<
        arkret_models_kernel::device_messages::DeviceMessagesGetResponseBody,
    >(&mut response)
    .await
    .unwrap();
    assert!(page.deliveries.is_empty());
    assert!(page.acknowledgement_token.is_none() && page.next_cursor.is_none());
    assert!(!page.has_more && !page.lost.unwrap_or(false));
    assert!(
        before == owned_welcome_footprint(pool, realm, &endpoint.pcr_realm_id).await,
        "refused physical read cannot consume Welcome, quota, notification or relay effects"
    );
    assert_eq!(
        private_before,
        owned_consumer_private_queue_cut_footprint(pool, expected_count, expected_state).await,
        "no new ACK or cursor, no queue mutation beyond the verified visibility state"
    );
}

pub(super) async fn case_owned_agent_device_messages_rechecks_owner_leave_before_signed_welcome_bytes()
 {
    boxed_owned_welcome(OwnedWelcomeCase::DeviceMessagesOwnerLeave).await;
}

pub(super) async fn case_owned_agent_device_messages_rechecks_policy_deny_before_signed_welcome_bytes()
 {
    boxed_owned_welcome(OwnedWelcomeCase::DeviceMessagesPolicyDeny).await;
}

// A second committed private group at this Station, with the same controller
// and signing device. This Agent's pending Welcome exists only in the first.
async fn unrelated_private_creation(input: &OwnedConsumerDeviceFlow) -> arkret_wire::StreamCommit {
    let pool = &input.pool;
    let controller = &input.principal.history.account;
    let station = &input.station.did;
    let project =
        ordinary_realm::bootstrap_unit_for_account("other-private-project", controller, station);
    let project = fixture_future(|| ordinary_realm::source_bootstrap(pool, project)).await;
    fixture_bootstrap_step(pool, &project, project.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let source = Box::pin(ordinary_realm::sidecar_project_strand(
        pool,
        project.transactions.last().unwrap(),
        controller,
    ))
    .await;
    let strand = arkret_wire::StrandId::from_event_id(&source.authority_commit.event.event_id);
    let mut create = Box::pin(ordinary_realm::sourced_private_create(
        pool,
        &source.authority_commit,
        controller,
    ))
    .await;
    assert_ne!(ordinary_realm::source_realm(&create), input.realm);
    create.authority_commit.commit.signature.verification_method =
        arkret_wire::DidUrl::new(format!("{station}#authority")).unwrap();
    ordinary_realm::seal_final_commit(&mut create.authority_commit.commit);
    create.self_producer_guard = Some(ordinary_realm::private_position(&create).guard);
    Box::pin(ordinary_realm::ensure_private(pool, &create, &strand)).await;
    let committed = PgAuthorityCommitStore { pool: pool.clone() }
        .committed_event(&create.authority_commit.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert!(committed.event.is_sidecar_genesis());
    assert!(committed.event.actor_id.as_account_id() == Some(controller));
    let signer = committed.event.account_device_producer().unwrap().unwrap();
    assert!(signer.device_id == input.principal.history.founding_device_id);
    assert_eq!(committed.commit.stream_position, 0);
    assert_ne!(
        committed.commit.stream_ref.scope_ref(),
        input.delivery.effective_scope
    );
    committed.commit
}

async fn pending_http_originals(input: &OwnedConsumerDeviceFlow, http: &OwnedConsumerHttpFixture) {
    use arkret_models_identity::{
        HistoricalSignerKeyQuerySender, HistoricalTargetRef, SignerKeyQuerySelector,
        SignerKeyResolution,
    };
    use arkret_wire::{CommittedEventView, ServiceOperationId, StreamRef};
    use diesel_async::RunQueryDsl;
    use salvo::http::StatusCode;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = diesel::sql_types::Jsonb)]
        commit_json: serde_json::Value,
    }
    let stream = StreamRef::from_scope(&input.delivery.effective_scope, None).unwrap();
    let store = PgAuthorityCommitStore {
        pool: input.pool.clone(),
    };
    let other = fixture_future(|| unrelated_private_creation(input)).await;
    let before = owned_consumer_private_queue_cut_footprint(&input.pool, 1, "queued").await;
    let mut commits = diesel::sql_query(
        "SELECT commit_json FROM stream_commits WHERE stream_ref=$1 ORDER BY stream_position",
    )
    .bind::<diesel::sql_types::Jsonb, _>(serde_json::json!(stream))
    .load::<Row>(&mut *input.pool.get().await.unwrap())
    .await
    .unwrap();
    // Keep the foreign genesis beside the two legitimate handshake slots.
    commits.push(Row {
        commit_json: serde_json::to_value(&other).unwrap(),
    });
    let mut queries = Vec::new();
    let mut wanted = Vec::new();
    for row in commits {
        let commit: arkret_wire::StreamCommit = serde_json::from_value(row.commit_json).unwrap();
        let original = store
            .committed_event(&commit.event_ref)
            .await
            .unwrap()
            .unwrap();
        let allowed = commit.stream_ref == stream
            && (commit.stream_position == 0 || commit.event_ref == input.delivery.commit_event_ref);
        let path = format!("/_arkret/self/committed-events/{}", commit.event_ref);
        let op = ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1;
        if allowed {
            for suffix in [
                "?include_payload=true",
                "?include_authority_signatures=true",
                "?include_payload=true&include_payload=false&include_authority_signatures=true",
                "?include_payload=true&include_authority_signatures=true&include_authority_signatures=true",
            ] {
                let mut response = Box::pin(owned_consumer_http_get(
                    http,
                    &format!("{path}{suffix}"),
                    op,
                ))
                .await;
                owned_consumer_assert_http_status(
                    &mut response,
                    StatusCode::NOT_FOUND,
                    "incomplete handshake request",
                )
                .await;
            }
        }
        let mut response = Box::pin(owned_consumer_http_get(
            http,
            &format!("{path}?include_payload=true&include_authority_signatures=true"),
            op,
        ))
        .await;
        let stage = if commit.stream_ref != stream {
            "another private group's creation"
        } else if commit.stream_position == 0 {
            "pending create"
        } else if allowed {
            "pending Add"
        } else {
            "pending unrelated row"
        };
        owned_consumer_assert_http_status(
            &mut response,
            if allowed {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            },
            stage,
        )
        .await;
        if allowed {
            let body = owned_consumer_take_response_json::<CommittedEventView>(&mut response)
                .await
                .unwrap();
            assert_eq!(
                body,
                CommittedEventView::Full(arkret_wire::CommittedEventFullView {
                    event: original.event.clone(),
                    commit: original.commit.clone()
                })
            );
        } else {
            let problem = owned_consumer_take_response_json::<arkret_wire::Problem>(&mut response)
                .await
                .unwrap();
            assert_eq!(problem.error_code(), Some(arkret_wire::ErrorCode::NotFound));
        }
        let device = original.event.account_device_producer().unwrap().unwrap();
        queries.push(SignerKeyQuerySelector::HistoricalEvent {
            sender: HistoricalSignerKeyQuerySender::AccountDevice {
                actor: original.event.actor_id.clone(),
                device_id: device.device_id,
                verification_method: original.event.producer_proof.unwrap().verification_method,
                committed_event_ref: HistoricalTargetRef {
                    event_id: commit.event_ref,
                    commit_id: commit.commit_id,
                    stream_position: commit.stream_position,
                },
            },
        });
        wanted.push(allowed);
    }
    assert!(wanted.len() >= 5 && wanted.iter().filter(|v| **v).count() == 2);
    let request = arkret_models_identity::SignerKeysQueryRequestBody {
        request_id: format!("ak:request:{}", uuid::Uuid::now_v7())
            .parse()
            .unwrap(),
        stream_ref: stream,
        queries,
        known_endpoint_bundle_refs: Vec::new(),
        recipient_account_id: Some(input.agent.clone()),
        recipient_actor_id: None,
    };
    let mut denied = request.clone();
    denied.queries = vec![request.queries[1].clone(), request.queries[2].clone()];
    // Changing only the enclosing private stream invalidates even the exact
    // Add and creation references. Check the legitimate batch after the denials.
    let mut swapped = request.clone();
    swapped.stream_ref = other.stream_ref;
    for (mut request, mixed) in [(denied, false), (swapped, false), (request, true)] {
        request.request_id = format!("ak:request:{}", uuid::Uuid::now_v7())
            .parse()
            .unwrap();
        request.validate().unwrap();
        let path = "/_arkret/self/signer-keys/resolve";
        let token = http.token.clone();
        let key = http.key.clone();
        let service = http.service.clone();
        let base = http.base_url.clone();
        let body = serde_json::to_value(&request).unwrap();
        let mut response = fixture_step(fixture_future(|| async move {
            let dpop = arkret_signatures::dpop::build_dpop_proof(
                &arkret_signatures::dpop::DpopProofRequest::new("POST", format!("{base}{path}"))
                    .access_token(token.clone()),
                &key,
            )
            .unwrap();
            salvo::test::TestClient::post(format!("http://server{path}"))
                .add_header("Authorization", format!("DPoP {token}"), true)
                .add_header("DPoP", dpop.header_value, true)
                .json(&body)
                .send(service.as_ref())
                .await
        }))
        .await;
        owned_consumer_assert_http_status(
            &mut response,
            StatusCode::OK,
            "pending historical signer slots",
        )
        .await;
        let result = owned_consumer_take_response_json::<
            arkret_models_identity::signer_key_operations::SignerKeyQueryResponseWire,
        >(&mut response)
        .await
        .unwrap();
        let result = result.bind(&request).unwrap();
        result.validate_for_request(&request).unwrap();
        for (slot, key) in result.resolutions.iter().enumerate() {
            if mixed && wanted[slot] {
                assert!(
                    matches!(key, SignerKeyResolution::HistoricalResolved { .. }),
                    "missing authorized slot {slot}"
                );
            } else {
                assert!(
                    matches!(key, SignerKeyResolution::Unavailable { .. }),
                    "unexpected resolution at {slot}"
                );
            }
        }
    }
    assert_eq!(
        before,
        owned_consumer_private_queue_cut_footprint(&input.pool, 1, "queued").await,
        "handshake reads must not change the queue, ACK tokens or cursors"
    );
}

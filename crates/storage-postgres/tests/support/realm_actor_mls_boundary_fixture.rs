// Included by realm_actor_mls_fixture.rs. Every case needs a fresh real setup;
// held response cuts from separate cases must never be nested on one Realm.

#[derive(Clone, Copy, Debug)]
pub(super) enum BoundaryCase {
    WorkerPublicationBudget,
    HumanPcrHandoff,
    ClaimExpiry,
    QueryExpiry,
    EncryptedReadExpiry,
    ExactCurrentFloor,
}

pub(super) async fn prepare_boundary_current_source(
    fixture: &Fixture,
) -> (arkret_wire::StrandId, EventId) {
    let scope = ScopeRef::Realm {
        realm_id: fixture.realm.clone(),
    };
    let mut event = fixture.admin_event(EventKind::StrandCreate, scope, json!({"object":{
        "schema":"ak.schema.strand.v1","realm_id":fixture.realm,
        "schema_refs":["ak.schema.calendar_event.v1"],
        "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
        "metadata":{"title":"Boundary current source before native membership","fields":{"calendar":{
            "start":"2026-10-19","end":"2026-10-20","timezone":"Etc/UTC","tzdb_version":"2025a","all_day":true,"status":"confirmed"}}},
        "state":"active","created_by":ActorId::account(fixture.pcr.history.account.clone()),
        "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
    }}));
    event.payload.get_mut("object").unwrap()["created_at"] = json!(
        arkret_canonical::format_timestamp_canonical(event.created_at)
    );
    event = fixture.sign_admin(event);
    let source = event.event_id.clone();
    let strand = arkret_wire::StrandId::from_event_id(&source);
    boxed_step(|| submit_human_event(fixture, event)).await;
    (strand, source)
}

// This invokes the actual registered Salvo route and real HTTP-signature
// authentication, retaining its production streaming response body. Reading
// the body later exercises the real handoff guard, not a fabricated response.
async fn boundary_native_response(
    fixture: &Fixture,
    state: &AppState,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    path: &str,
    operation: ServiceOperationId,
    body: Option<Value>,
) -> salvo::Response {
    let metadata = AppletManagedDeviceMetadata {
        actor_id: authority.actor_id.clone(),
        device_id: authority.device_id.clone(),
        authorization_event_id: authority.authorization_ref.event_id.clone(),
        applet_id: authority.applet_id.clone(),
        effective_scope: ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        },
    };
    let uri = format!(
        "{}{path}",
        state.config().public_base_url.trim_end_matches('/')
    );
    let url = url::Url::parse(&uri).unwrap();
    let mut headers = vec![
        (
            "destination-service-id".into(),
            state.service_core_id().to_string(),
        ),
        (
            "arkret-managed-device".into(),
            metadata.to_header_value().unwrap(),
        ),
    ];
    let bytes = body
        .as_ref()
        .map(|value| arkret_canonical::canonical_json_bytes(value).unwrap());
    let digest = bytes.as_ref().map(|value| content_digest_header(value));
    let mut covered = vec![];
    if let Some(value) = &body {
        headers.push(("content-type".into(), "application/json".into()));
        headers.push(("content-digest".into(), digest.clone().unwrap()));
        covered.push("content-digest");
        if operation.descriptor().idempotency_mechanism == Some("idempotency_key") {
            let id = value
                .get("claim_request_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| uuid::Uuid::now_v7().to_string());
            headers.push(("idempotency-key".into(), id));
            covered.push("idempotency-key");
        }
    }
    let verb = if body.is_some() { "POST" } else { "GET" };
    assert!(operation.matches_http_request(verb, url.path()));
    let parts = SignedRequestParts {
        method: verb.into(),
        target_uri: uri.clone(),
        authority: url[url::Position::BeforeHost..url::Position::AfterPort].into(),
        path: path.into(),
        headers,
        body_digest: digest,
    };
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
    let method = format!("did:key:{fingerprint}#{fingerprint}");
    let signed = sign_http_message_for_scenario(
        &parts,
        HttpSignatureScenario::AppletManagedDeviceV1,
        &covered,
        "sig1",
        &method,
        arkret_canonical::Timestamp::now().as_second(),
        &SigningKey::from_bytes(&[79; 32]),
    )
    .unwrap();
    let mut request = if body.is_some() {
        TestClient::post(uri)
    } else {
        TestClient::get(uri)
    };
    for (name, value) in parts.headers {
        request = request.add_header(
            salvo::http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value,
            true,
        );
    }
    if let Some(bytes) = bytes {
        request = request.body(bytes);
    }
    request
        .add_header("signature-input", signed.signature_input_header, true)
        .add_header("signature", signed.signature_header, true)
        .send(&service(state.clone()))
        .await
}

async fn boundary_reopen(fixture: &Fixture) -> AppState {
    let state = boxed_step(|| {
        coland_test_support::app_state_with_persistence(
            fixture.state.config().clone(),
            Arc::new(coland_storage_postgres::PgPersistenceStore::new(
                fixture.pool.clone(),
            )),
        )
    })
    .await;
    boxed_step(|| state.hydrate()).await.unwrap();
    assert_eq!(state.service_core_id(), fixture.state.service_core_id());
    state
}

async fn boundary_publish_human(fixture: &Fixture) -> arkret_wire::KeyPackageRef {
    let history = &fixture.pcr.history;
    let identity = arkret_mls::ArkretMlsIdentity::new_human_device(
        ActorId::account(history.account.clone()),
        history.founding_device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(
            &history.founding_device_signing_seed,
        )),
    )
    .unwrap()
    .with_endpoint_auth_bundle(history.founding_endpoint())
    .unwrap();
    let upload = identity
        .signed_key_packages_upload_request(
            &[identity.key_package_record().unwrap()],
            history.device_verification_method.as_str(),
        )
        .unwrap();
    let reference =
        arkret_wire::KeyPackageRef::new(upload.keypackages[0].keypackage_ref.as_str()).unwrap();
    let upload_body = json!(upload);
    let (status, value) = boxed_step(|| {
        fixture.admin_post(
            "/_arkret/self/keys/keypackages/upload",
            ServiceOperationId::SelfKeysKeypackagesCommandUploadV1.as_str(),
            &upload_body,
            None,
        )
    })
    .await;
    assert_eq!(status, StatusCode::OK, "real Human publication: {value}");
    assert_eq!(
        serde_json::from_value::<arkret_models_crypto::KeyPackagesUploadResponseBody>(
            value.clone()
        )
        .unwrap()
        .accepted_count,
        1
    );
    reference
}

// #60 + #61. The first package does not exist when worker B starts. All six
// commands use the same accepted complete RealmActor and genuine Device key.
async fn boundary_worker_publication_and_budget(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
) {
    use coland_storage::MlsKeyPackageStore as _;
    let reopened = boxed_step(|| boundary_reopen(fixture)).await;
    let store = coland_storage_postgres::PgMlsKeyPackageStore {
        pool: fixture.pool.clone(),
    };
    let mut originals = vec![];
    let mut commands = vec![];
    for index in 0..6 {
        let reference = boxed_step(|| boundary_publish_human(fixture)).await;
        let row = store.get_by_ref(reference.as_str()).await.unwrap().unwrap();
        assert!(row.claimed_by_mls_group_id.is_none());
        let command = claim_request_with_lifetime(
            authority,
            fixture,
            reference.as_str(),
            jiff::SignedDuration::from_mins(4),
        );
        let state = if index % 2 == 0 {
            &reopened
        } else {
            &fixture.state
        };
        let mut response = boxed_step(|| {
            boundary_native_response(
                fixture,
                state,
                authority,
                "/_arkret/self/keys/keypackages/claim",
                ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
                Some(json!(command)),
            )
        })
        .await;
        let status = response.status_code.unwrap();
        let bytes = response.take_bytes(None).await.unwrap().to_vec();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        if index < 5 {
            assert_eq!(
                status,
                StatusCode::OK,
                "real native worker attempt {index}: {value}"
            );
            let outcome: KeyPackagesClaimResponseBody = serde_json::from_value(value).unwrap();
            assert_eq!(outcome.claims.len(), 1);
            assert_eq!(outcome.claims[0].keypackage_ref, reference.as_str());
            assert_eq!(
                outcome.claims[0].actor_id,
                ActorId::account(fixture.pcr.history.account.clone())
            );
            originals.push(bytes);
        } else {
            assert_eq!(
                status,
                StatusCode::BAD_REQUEST,
                "sixth shared native budget attempt: {value}"
            );
            assert_eq!(value["type"], "https://arkret.org/problems/claim_failed");
            assert!(
                store
                    .get_by_ref(reference.as_str())
                    .await
                    .unwrap()
                    .unwrap()
                    .claimed_by_mls_group_id
                    .is_none()
            );
            let row = store
                .get_peer_claim(
                    command.service_binding.source_id.as_str(),
                    command.claim_request_id.as_str(),
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(row.state, "claim_failed");
            assert!(row.keypackage_id.is_none() && row.outcome.is_none());
        }
        commands.push(command);
    }
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    let mut replay = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(commands[0])),
        )
    })
    .await;
    assert_eq!(replay.status_code, Some(StatusCode::OK));
    assert_eq!(
        replay.take_bytes(None).await.unwrap().as_ref(),
        originals[0].as_slice()
    );
    let mut denied = boxed_step(|| {
        boundary_native_response(
            fixture,
            &reopened,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(commands[5])),
        )
    })
    .await;
    assert_eq!(denied.status_code, Some(StatusCode::BAD_REQUEST));
    let value: Value = denied.take_json().await.unwrap();
    assert_eq!(value["type"], "https://arkret.org/problems/claim_failed");
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before,
        "accepted/denied original retries may not make another budget decision or replace material"
    );
}

async fn boundary_install_deadline(
    fixture: &Fixture,
    package: &AppletPackage,
    child: &GrantId,
) -> arkret_canonical::Timestamp {
    let record = fixture
        .state
        .test_persistence()
        .applets()
        .get(
            package.applet_id.as_str(),
            package.service_id.as_str(),
            &coland_storage::applet_effective_scope_key(&ScopeRef::Realm {
                realm_id: fixture.realm.clone(),
            })
            .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
    let originals: Vec<Event> =
        serde_json::from_value(record["capability_grant_events"].clone()).unwrap();
    assert!(!originals.is_empty());
    let mut deadline = None;
    for event in originals {
        assert_ne!(
            &GrantId::from_event_id(&event.event_id),
            child,
            "separate durable business authority must not be an expiring installation original"
        );
        let payload: CapabilityGrantPayload = serde_json::from_value(json!(event.payload)).unwrap();
        let expiries: Vec<_> = payload
            .grant
            .constraints
            .iter()
            .filter(|c| {
                c.constraint_kind == GrantConstraintKind::Temporal
                    && c.effect == GrantConstraintEffect::Allow
            })
            .filter_map(|c| c.expires_at)
            .collect();
        assert_eq!(
            expiries.len(),
            1,
            "fresh real installation must give every original one independent finite window"
        );
        if let Some(expected) = deadline {
            assert_eq!(expected, expiries[0]);
        } else {
            deadline = Some(expiries[0]);
        }
    }
    let deadline = deadline.unwrap();
    assert!(
        deadline > arkret_canonical::Timestamp::now(),
        "finite installation expired during genuine setup; do not enlarge production TTL or fake time"
    );
    deadline
}

async fn boundary_wait_until(deadline: arkret_canonical::Timestamp) {
    assert!(
        arkret_canonical::Timestamp::now() < deadline,
        "must prepare the real response while authorization is live"
    );
    tokio::time::sleep(
        std::time::Duration::try_from(deadline - arkret_canonical::Timestamp::now()).unwrap()
            + std::time::Duration::from_millis(80),
    )
    .await;
    assert!(arkret_canonical::Timestamp::now() >= deadline);
}

async fn boundary_business_source_still_live(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
) {
    let rows = fixture
        .state
        .test_persistence()
        .capability_grant_current_states()
        .snapshot_for_realm(&fixture.realm)
        .await
        .unwrap();
    let grants = rows
        .into_iter()
        .map(|row| (row.grant_id, row.value))
        .collect::<BTreeMap<_, _>>();
    let current=arkret_policy::grant_authority::current_subject_grants(&authority.actor_id,"ak.event.read",
        &arkret_wire::WireResourceSelector::realm(fixture.realm.clone()),&grants,arkret_canonical::Timestamp::now(),
        |reference|matches!(reference,IssuerAuthorityRef::RealmRoot{realm_id,authority_event_ref,authority_generation}
            if realm_id==&fixture.realm && Some(authority_event_ref)==fixture.authority_event_ref.as_ref() && *authority_generation==0)).unwrap();
    assert!(
        current.iter().any(|grant| &grant.id == child),
        "separate authentic business/read grant must remain current after every original installation grant expires"
    );
}

async fn boundary_exact_current(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    source: &(arkret_wire::StrandId, EventId),
) -> arkret_models_applet::exact_current_state::ExactCurrentStateReadRequestBody {
    use arkret_models_applet::exact_current_state::*;
    let path = format!("/_arkret/self/committed-events/{}", source.1);
    let mut historical = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    if historical.status_code == Some(StatusCode::OK) {
        let value: arkret_wire::CommittedEventView = historical.take_json().await.unwrap();
        assert!(
            !matches!(value, arkret_wire::CommittedEventView::Full(_)),
            "pre-join original must remain below the real history floor"
        );
    } else {
        assert_eq!(historical.status_code, Some(StatusCode::NOT_FOUND));
    }
    let request = ExactCurrentStateReadRequestBody {
        stream_ref: arkret_wire::StreamRef::Realm {
            realm_id: fixture.realm.clone(),
        },
        selector: ExactCurrentStateSelector::CalendarScheduleSource(
            CalendarScheduleSourceExactSelector {
                kind: CalendarScheduleSourceExactSelectorKind::CalendarScheduleSource,
                strand_id: source.0.clone(),
            },
        ),
    };
    request.validate().unwrap();
    let mut response = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let outcome: ExactCurrentStateReadResponseBody = response.take_json().await.unwrap();
    let ExactCurrentStateReadResponseBody::Present {
        governance_generation,
        current_state: ExactCurrentState::CalendarScheduleSource(row),
        ..
    } = &outcome
    else {
        panic!("actual below-floor source current missing")
    };
    outcome
        .validate_for_request(&request, *governance_generation)
        .unwrap();
    assert_eq!(
        row.value.effective_scope,
        ScopeRef::Realm {
            realm_id: fixture.realm.clone()
        }
    );
    assert_eq!(row.value.source.as_ref().unwrap().event_id, source.1);
    assert!(row.value.metadata_context.is_none());
    let reopened = boxed_step(|| boundary_reopen(fixture)).await;
    let mut cold = boxed_step(|| {
        boundary_native_response(
            fixture,
            &reopened,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(cold.status_code, Some(StatusCode::OK));
    let cold: ExactCurrentStateReadResponseBody = cold.take_json().await.unwrap();
    assert_eq!(json!(outcome), json!(cold));
    request
}

// #57 and #63 run separately, each with a genuinely accepted finite install.
// A claim's own four-minute lease and the Device lifetime remain live at expiry.
async fn boundary_claim_expiry(
    fixture: &Fixture,
    package: &AppletPackage,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    query_owner: bool,
) {
    let deadline = boxed_step(|| boundary_install_deadline(fixture, package, child)).await;
    assert!(authority.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    let (command, outcome) = if query_owner {
        boxed_step(|| boundary_claim_native_recipient(fixture, authority)).await
    } else {
        let reference = boxed_step(|| boundary_publish_human(fixture)).await;
        let command = claim_request_with_lifetime(
            authority,
            fixture,
            reference.as_str(),
            jiff::SignedDuration::from_mins(4),
        );
        let (status, value) = boxed_step(|| {
            device_post(
                fixture,
                authority,
                "/_arkret/self/keys/keypackages/claim",
                ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
                json!(command),
            )
        })
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "real native claim before separate consent expiry: {value}"
        );
        (command, serde_json::from_value(value).unwrap())
    };
    assert!(outcome.claim_receipt.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    let (path, operation, body) = if query_owner {
        (
            "/_arkret/self/keys/keypackage-claims/resolve",
            ServiceOperationId::SelfKeysKeypackageClaimReadResolveV1,
            json!(KeyPackagesClaimQueryRequestBody {
                claim_id: arkret_wire::KeypackageClaimId::new(outcome.claims[0].claim_id.as_str())
                    .unwrap()
            }),
        )
    } else {
        (
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            json!(command),
        )
    };
    let mut prepared = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            path,
            operation,
            Some(body.clone()),
        )
    })
    .await;
    assert_eq!(
        prepared.status_code,
        Some(StatusCode::OK),
        "real native response must prepare before finite install authorization ends"
    );
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    boxed_step(|| boundary_wait_until(deadline)).await;
    assert!(
        arkret_canonical::Timestamp::now() < outcome.claim_receipt.expires_at
            && arkret_canonical::Timestamp::now() < authority.expires_at
    );
    assert!(
        prepared.take_bytes(None).await.is_err(),
        "actual prepared original must not disclose after independent installation E2EE authorization expiry"
    );
    drop(prepared);
    boxed_step(|| boundary_business_source_still_live(fixture, authority, child)).await;
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            path,
            operation,
            Some(body),
        )
    })
    .await;
    assert_eq!(
        refused.status_code,
        Some(if query_owner {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::BAD_REQUEST
        })
    );
    let problem: Value = refused.take_json().await.unwrap();
    assert_eq!(
        problem["type"],
        if query_owner {
            "https://arkret.org/problems/keypackage_unknown"
        } else {
            "https://arkret.org/problems/claim_failed"
        }
    );
    assert!(problem.get("claims").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
}

async fn boundary_claim_native_recipient(
    fixture: &Fixture,
    authority: &coland_storage::AppletManagedDeviceAuthority,
) -> (KeyPackagesClaimRequestBody, KeyPackagesClaimResponseBody) {
    let identity = arkret_mls::ArkretMlsIdentity::new_realm_device(
        authority.actor_id.clone(),
        authority.device_id.clone(),
        arkret_mls::ArkretMlsSigner::from_ed25519_signing_key(SigningKey::from_bytes(&[79; 32])),
    )
    .unwrap();
    let method = format!("{}#{}", authority.native_did, authority.device_id);
    let mut upload = identity
        .signed_key_packages_upload_request(&[identity.key_package_record().unwrap()], &method)
        .unwrap();
    upload.mls_group_id = Some(
        ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        }
        .canonical_mls_group_id()
        .unwrap(),
    );
    let (status, value) = boxed_step(|| {
        device_post(
            fixture,
            authority,
            "/_arkret/self/keys/keypackages/upload",
            ServiceOperationId::SelfKeysKeypackagesCommandUploadV1,
            json!(upload),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "genuine native recipient publication: {value}"
    );
    assert_eq!(
        serde_json::from_value::<arkret_models_crypto::KeyPackagesUploadResponseBody>(
            value.clone()
        )
        .unwrap()
        .accepted_count,
        1
    );
    let history = &fixture.pcr.history;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut command = claim_request_with_lifetime(
        authority,
        fixture,
        &upload.keypackages[0].keypackage_ref,
        jiff::SignedDuration::from_mins(4),
    );
    command.requester_actor_id = None;
    command.requester_account_id = Some(history.account.clone());
    command.target_account_id = None;
    command.target_actor_id = Some(authority.actor_id.clone());
    command.target_device_ids = vec![authority.device_id.clone()];
    command.requester_authorization = PeerKeyPackageRequesterAuthorization::Device {
        verification_method: history.device_verification_method.clone(),
        requester_device_id: history.founding_device_id.clone(),
        device_authorize_event_id: history
            .events
            .iter()
            .find(|e| e.kind == EventKind::DeviceAuthorize)
            .unwrap()
            .event_id
            .clone(),
        signed_at: at,
        signature: arkret_signatures::keypackages::keypackage_signature_from_bytes(
            history.device_verification_method.as_str(),
            &[0; 64],
        )
        .unwrap(),
    };
    let input = keypackage_claim_authorization_signing_bytes(
        &command.unsigned_request(),
        &command.service_binding,
        &command.requester_authorization,
    )
    .unwrap();
    let PeerKeyPackageRequesterAuthorization::Device { signature, .. } =
        &mut command.requester_authorization
    else {
        unreachable!()
    };
    *signature = arkret_signatures::keypackages::sign_keypackage_signing_input(
        &history.founding_device_signing_seed,
        history.device_verification_method.as_str(),
        &input,
    )
    .unwrap();
    command.validate_shape().unwrap();
    let command_body = json!(command);
    let (status, value) = boxed_step(|| {
        fixture.admin_post(
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1.as_str(),
            &command_body,
            Some(command.claim_request_id.as_str()),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "genuine Human claim of native recipient: {value}"
    );
    let outcome: KeyPackagesClaimResponseBody = serde_json::from_value(value).unwrap();
    assert_eq!(outcome.claims.len(), 1);
    assert_eq!(outcome.claims[0].actor_id, authority.actor_id);
    assert_eq!(
        outcome.claims[0].device_id.as_ref(),
        Some(&authority.device_id)
    );
    assert_eq!(
        outcome.claims[0].device_authorize_event_id.as_ref(),
        Some(&authority.authorization_ref.event_id)
    );
    (command, outcome)
}

async fn boundary_encrypted_message(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &RealmActorCreatePayload,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    strand_id: &arkret_wire::StrandId,
    group: &mut arkret_mls::ArkretMlsGroup,
) -> Event {
    let scope = candidate.creation_scope.clone();
    let mut payload =
        arkret_models_collaboration::events_payloads::message::MessageCreatePayload::with_content(
            strand_id.clone(),
            "discussion",
            arkret_models_collaboration::events_payloads::message::ContentBlock::new(
                arkret_models_collaboration::events_payloads::message::ContentBlockKind::Text,
                "Real native encrypted bytes before independent E2EE consent expiry",
            ),
        );
    let signer = Ed25519PayloadSigner::new(
        SigningKey::from_bytes(&[79; 32]),
        authority.native_did.clone(),
        DidUrl::new(format!("{}#{}", authority.native_did, authority.device_id)).unwrap(),
    );
    let mut original = signed_event(
        package,
        candidate.actor_id.clone(),
        scope.clone(),
        EventKind::MessageCreate,
        json!(payload),
        Some(child),
        &signer,
    );
    let content = arkret_canonical::canonical_json_bytes(&payload.content.take().unwrap()).unwrap();
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(&scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let header = arkret_models_crypto::encrypted_envelope::EventContentPreEncryptionHeader::reconstruct(
        "1.0",
        arkret_models_collaboration::events_payloads::message::MESSAGE_CONTENT_BLOCK_MLS_CONTENT_TYPE,
        arkret_wire::EncryptedPayloadScheme::EpochContentAead,
        scope.clone(),
        EventKind::MessageCreate.as_str(),
        group.epoch(),
        current.current_mls_commit_event_ref.clone(),
        group.local_content_sender_domain().unwrap(),
        arkret_models_crypto::encrypted_envelope::EventContentRoutingContext::None,
        super::realm_actor_mls_fixture::content_material(
            fixture,
            group,
            &original,
            &current.current_mls_commit_event_ref,
        )
        .await,
    )
    .unwrap();
    payload.encrypted_content = Some(
        arkret_mls::encrypted_envelope_from_payload(
            &group.encrypt_payload(header, &content).unwrap(),
        )
        .unwrap(),
    );
    original.payload = serde_json::from_value(json!(payload)).unwrap();
    coland_test_support::mls_content::resign(&mut original, [79; 32]).unwrap();
    let event = original;
    let (status, value) = boxed_step(|| {
        device_post(
            fixture,
            authority,
            "/_arkret/self/events",
            ServiceOperationId::SelfEventsCommandSubmitV1,
            json!(SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(event.clone())
            )),
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "genuine native encrypted Message acceptance: {value}"
    );
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(accepted.event, event);
    assert!(event.payload.contains_key("encrypted_content"));
    assert!(!event.payload.contains_key("content"));
    event
}

// Only this fixture's accepted native Device can publish the exact live
// group root. The manager selects the series; it never gives this Device an
// archive private key. Frozen root/packet bytes are encrypted and made durable
// before PUT, and the positive read starts only after the real ACK.
async fn boundary_publish_first_root(
    fixture: &Fixture,
    native: &super::realm_native_fixture::NativeService,
    candidate: &RealmActorCreatePayload,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    group: &arkret_mls::ArkretMlsGroup,
) -> tempfile::TempDir {
    use arkret_bridge_runtime::AuthoringStore as _;
    use arkret_event_draft::EventPayloadExt as _;
    use arkret_http_client::own_station_device_results::{
        OwnStationDeviceBinding, OwnStationDeviceClient, OwnStationDeviceInstance,
        OwnStationDeviceSnapshot, OwnStationDeviceSource,
    };
    use chacha20poly1305::aead::{Aead as _, KeyInit as _, Payload};
    use ed25519_dalek::Signer as _;

    struct AcceptedBoundaryDevice(OwnStationDeviceSnapshot);
    impl OwnStationDeviceSource for AcceptedBoundaryDevice {
        fn snapshot(&self) -> arkret_http_client::Result<OwnStationDeviceSnapshot> {
            Ok(self.0.clone())
        }
    }
    let scope = &candidate.creation_scope;
    assert_eq!(&authority.actor_id, &candidate.actor_id);
    assert_eq!(authority.applet_id, native.package.applet_id);
    let selected = super::realm_native_fixture::fixture_select_native_series(
        fixture,
        native,
        &candidate.actor_id,
        scope,
    )
    .await;
    let (_, governance, keys, resolution) = super::realm_native_fixture::fixture_archive_inventory(
        fixture,
        native,
        &candidate.actor_id,
    )
    .await;
    let key = SigningKey::from_bytes(&[79; 32]);
    assert_eq!(
        key.verifying_key().to_bytes().as_slice(),
        authority.public_key.as_slice()
    );
    let metadata = AppletManagedDeviceMetadata {
        actor_id: candidate.actor_id.clone(),
        device_id: authority.device_id.clone(),
        authorization_event_id: authority.authorization_ref.event_id.clone(),
        applet_id: authority.applet_id.clone(),
        effective_scope: scope.clone(),
    };
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
    let base: url::Url = fixture.state.config().public_base_url.parse().unwrap();
    let client = arkret_http_client::Client::builder(base)
        .allow_insecure_localhost()
        .tls_certs_only(super::realm_native_fixture::native_roots())
        .timeout(std::time::Duration::from_secs(30))
        .retry(arkret_http_client::RetryConfig::disabled())
        .build()
        .unwrap()
        .with_managed_device_http_signer(
            metadata.clone(),
            fixture.state.service_core_id(),
            arkret_http_client::HttpMessageSigner::new(
                format!("did:key:{fingerprint}#{fingerprint}"),
                key.clone(),
            ),
        )
        .unwrap();
    let description = client
        .describe_for_role(arkret_wire::ServiceKind::Station)
        .await
        .unwrap();
    let binding =
        OwnStationDeviceBinding::from_description(client.base_url(), &description).unwrap();
    let source = OwnStationDeviceSnapshot::new(
        binding,
        &governance,
        &metadata,
        key.verifying_key().to_bytes(),
        authority.not_before,
        authority.expires_at,
        0,
        OwnStationDeviceInstance::default(),
    )
    .unwrap();
    let client =
        OwnStationDeviceClient::new(client, Arc::new(AcceptedBoundaryDevice(source))).unwrap();
    let input = client
        .realm_actor_backup_prepare_input(
            arkret_canonical::base64url_encode(rand::random::<[u8; 32]>()),
            &governance,
            &resolution,
            &keys,
        )
        .await
        .unwrap();
    let input = input.value().unwrap().clone();
    assert_eq!(input.active_series_id, selected.active_series_id);
    let head = client
        .native_key_backup_head(&arkret_models_crypto::RealmActorBackupHeadQuery::new(
            candidate.actor_id.as_realm_actor_id().unwrap().clone(),
        ))
        .await
        .unwrap();
    assert!(
        head.value().unwrap().items.is_empty(),
        "this is genuine first publication, not repair"
    );
    assert_eq!(
        head.value()
            .unwrap()
            .active_series
            .secret_storage
            .series_id(),
        Some(&input.active_series_id)
    );
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    assert_eq!(current.epoch, group.epoch());
    assert_eq!(&current.effective_scope, group.scope());
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&current.current_mls_commit_event_ref)
        .await
        .unwrap()
        .unwrap();
    let accepted = arkret_wire::CommittedEventFullView {
        event: accepted.event,
        commit: accepted.commit,
    };
    let accepted_governor = governance
        .authority_service_at(accepted.commit.governance_generation)
        .unwrap();
    let accepted_document = arkret_identity::authenticated_service_document_at(
        &resolution,
        accepted_governor,
        accepted.commit.committed_at,
    )
    .unwrap();
    arkret_identity::validate_verification_method_relationship(
        &accepted_document,
        &accepted.commit.signature.verification_method,
        &accepted_document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .unwrap();
    let mut accepted_keys = keys.clone();
    accepted_keys.insert_at(
        &accepted.commit.signature.verification_method,
        accepted.commit.signature.created_at,
        arkret_identity::public_key_material_from_document(
            &accepted_document,
            &accepted.commit.signature.verification_method,
        )
        .unwrap(),
    );
    governance
        .verify_commit(&accepted.commit, &accepted_keys)
        .unwrap();
    group
        .verify_installed_historical_base(&accepted, &accepted.event.event_id)
        .unwrap();
    let founding = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&fixture.realm.event_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(founding.event.kind, EventKind::RealmCreate);
    let context = arkret_models_crypto::ContentRootContext {
        effective_scope: scope.clone(),
        genesis_event_ref: current.genesis_event_ref,
        epoch: current.epoch,
        group_state_ref: current.current_mls_commit_event_ref,
        cipher_suite: group.group_ciphersuite_canonical_id().unwrap().to_owned(),
        encryption_backup_strategy: founding
            .event
            .as_realm_create()
            .unwrap()
            .object
            .initial_encryption_backup_strategy,
        backup_strategy_ref: founding.event.event_id,
    };
    let secret = group.export_content_root(&context).unwrap();
    let root_ref = arkret_crypto::content_history::content_root_ref(&secret, &context).unwrap();
    let root = arkret_models_crypto::ContentRootBackupEntry {
        item_kind: arkret_models_crypto::ContentRootItemKind::ContentEpochRoot,
        secret_id: format!("root_{}", root_ref.as_str().trim_start_matches("sha256:")),
        root_context: context,
        root_ref,
        root_base64url: secret,
    };
    let packet = arkret_crypto::content_history::RealmActorContentRootBackupDraft {
        backup_id: arkret_wire::BackupId::new(format!("ak:backup:{}", uuid::Uuid::now_v7()))
            .unwrap(),
        realm_actor_id: candidate.actor_id.as_realm_actor_id().unwrap().clone(),
        created_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
        author: arkret_crypto::backup::KeyBackupAuthorizationBinding {
            device_id: authority.device_id.clone(),
            verification_method: DidUrl::new(format!(
                "{}#{}",
                authority.native_did, authority.device_id
            ))
            .unwrap(),
            signature_algorithm: arkret_models_crypto::KeyBackupSignatureAlgorithm::Ed25519,
            device_authorize_event_id: authority.authorization_ref.event_id.clone(),
        },
        prepare_input: input,
        domain_separation: arkret_models_crypto::KeyBackupDomainSeparation {
            subdomain: "key_backup".into(),
            aead_aad_extensions: Default::default(),
        },
        series_sequence: 0,
        supersedes: None,
    }
    .seal(root.clone(), |bytes| {
        Ok(key.sign(bytes).to_bytes().to_vec())
    })
    .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let journal_path = directory.path().join("first-root.redb");
    let slot = arkret_canonical::canonical_sha256(&(
        &candidate.actor_id,
        &root.root_context,
        &packet.backup_id,
    ))
    .unwrap();
    let frozen = arkret_keystore::KeyBytes::new(
        arkret_canonical::canonical_json_bytes(&(&root, &packet)).unwrap(),
    );
    // Explicit fixture-owned daily KEK, recoverable on reopen and independent
    // of the actual manager-only vault. No manager secret enters this helper.
    let wrapping_key = [0x53; 32];
    let nonce = rand::random::<[u8; 24]>();
    let cipher = chacha20poly1305::XChaCha20Poly1305::new_from_slice(&wrapping_key).unwrap();
    let encrypted = cipher
        .encrypt(
            &chacha20poly1305::XNonce::from(nonce),
            Payload {
                msg: frozen.as_slice(),
                aad: slot.as_bytes(),
            },
        )
        .unwrap();
    let frozen_record = format!(
        "{}.{}",
        arkret_canonical::base64url_encode(nonce),
        arkret_canonical::base64url_encode(&encrypted)
    );
    let store = arkret_bridge_runtime::FileAuthoringStore::new(journal_path.clone()).unwrap();
    assert!(
        store
            .compare_exchange_batch(
                &[(slot.clone(), None)],
                &[(slot.clone(), Some(frozen_record.clone()))]
            )
            .unwrap()
    );
    drop(store);
    let store = arkret_bridge_runtime::FileAuthoringStore::new(journal_path).unwrap();
    let reopened_record = store.load(&slot).unwrap().unwrap();
    assert_eq!(reopened_record, frozen_record);
    let (stored_nonce, stored_ciphertext) = reopened_record.split_once('.').unwrap();
    let stored_nonce = arkret_canonical::base64url_decode(stored_nonce).unwrap();
    let stored_ciphertext = arkret_canonical::base64url_decode(stored_ciphertext).unwrap();
    let reopened = cipher
        .decrypt(
            &chacha20poly1305::XNonce::try_from(stored_nonce.as_slice()).unwrap(),
            Payload {
                msg: &stored_ciphertext,
                aad: slot.as_bytes(),
            },
        )
        .unwrap();
    assert_eq!(
        reopened.as_slice(),
        frozen.as_slice(),
        "exact root and signed first-PUT packet survive real close/open before the network"
    );
    let idempotency = format!(
        "arkret-key-backup-{}",
        arkret_canonical::canonical_sha256(&packet)
            .unwrap()
            .trim_start_matches("sha256:")
    );
    let response = client
        .put_native_key_backup(&packet, &idempotency)
        .await
        .unwrap();
    let response = response.value().unwrap();
    assert_eq!(response.backup_id, packet.backup_id);
    assert_eq!(response.ciphertext_digest, packet.ciphertext_digest);
    let document = arkret_identity::authenticated_service_document_at(
        &resolution,
        governance.current_service_id(),
        response.admission.accepted_at,
    )
    .unwrap();
    arkret_identity::validate_verification_method_relationship(
        &document,
        &response.admission.signature.verification_method,
        &document.id,
        arkret_identity::DidVerificationRelationship::AssertionMethod,
    )
    .unwrap();
    let receipt_key = arkret_identity::public_key_material_from_document(
        &document,
        &response.admission.signature.verification_method,
    )
    .unwrap();
    arkret_signatures::realm_actor_content_backup::verify_realm_actor_content_backup_admission_signature(&response.admission, &receipt_key).unwrap();
    arkret_signatures::realm_actor_content_backup::verify_realm_actor_backup_packet(
        &packet,
        &response.admission,
    )
    .unwrap();
    let accepted_slot = format!("{slot}/accepted");
    assert!(
        store
            .compare_exchange_batch(
                &[(slot, Some(frozen_record)), (accepted_slot.clone(), None)],
                &[(
                    accepted_slot,
                    Some(serde_json::to_string(response).unwrap())
                )],
            )
            .unwrap()
    );
    let retained = super::realm_actor_mls_fixture::retained_backups(fixture).await;
    let retained = retained
        .iter()
        .find(|backup| backup.backup_id == packet.backup_id)
        .unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(retained).unwrap(),
        arkret_canonical::canonical_json_bytes(&packet).unwrap()
    );
    assert_eq!(retained.actor_id, candidate.actor_id);
    assert_eq!(
        retained.contents[0].root_context.as_ref(),
        Some(&root.root_context)
    );
    assert_eq!(
        retained.contents[0]
            .root_ref
            .as_ref()
            .map(|reference| reference.as_str()),
        Some(root.root_ref.as_str())
    );
    directory
}

// #80: original encrypted Message, live separate read parent and live Device,
// but all original installation authorization grants expire before body read.
async fn boundary_encrypted_read_expiry(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &RealmActorCreatePayload,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    strand_id: &arkret_wire::StrandId,
    group: &mut arkret_mls::ArkretMlsGroup,
) {
    let deadline = boxed_step(|| boundary_install_deadline(fixture, package, child)).await;
    assert!(authority.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    assert!(
        authority.scopes.permits(
            &candidate.creation_scope,
            &[
                arkret_wire::CapabilityActionId::EventRead,
                arkret_wire::CapabilityActionId::ObjectReadContent,
            ],
        ),
        "the original native Device must authorize both Event and full Message content reading"
    );
    let event = boxed_step(|| {
        boundary_encrypted_message(
            fixture, package, candidate, authority, child, strand_id, group,
        )
    })
    .await;
    let path = format!("/_arkret/self/committed-events/{}", event.event_id);
    assert!(
        arkret_canonical::Timestamp::now() < deadline,
        "the initial positive encrypted read must precede the original installation deadline"
    );
    let mut positive = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    let positive_status = positive.status_code;
    let positive_body = positive.take_bytes(None).await.unwrap();
    assert_eq!(
        positive_status,
        Some(StatusCode::OK),
        "initial positive encrypted Message read: {}",
        String::from_utf8_lossy(&positive_body)
    );
    let positive: arkret_wire::CommittedEventView = serde_json::from_slice(&positive_body).unwrap();
    let arkret_wire::CommittedEventView::Full(original) = positive else {
        panic!("actual encrypted original must initially be Full")
    };
    assert_eq!(original.event, event);
    let mut prepared = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    assert_eq!(prepared.status_code, Some(StatusCode::OK));
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    boxed_step(|| boundary_wait_until(deadline)).await;
    assert!(arkret_canonical::Timestamp::now() < authority.expires_at);
    assert!(
        prepared.take_bytes(None).await.is_err(),
        "actual prepared ciphertext must not be disclosed after original installation consent expires"
    );
    drop(prepared);
    boxed_step(|| boundary_business_source_still_live(fixture, authority, child)).await;
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            &path,
            ServiceOperationId::SelfCommittedEventResourceGetV1,
            None,
        )
    })
    .await;
    assert_eq!(refused.status_code, Some(StatusCode::NOT_FOUND));
    let problem: Value = refused.take_json().await.unwrap();
    assert!(problem.get("event").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
}

// #81 uses ordinary installation and a separate, actually authored finite
// EventRead parent. Other original installation grants remain current; this
// expiry is a business read-source boundary, not the independent E2EE gate.
async fn boundary_finite_read_parent(
    fixture: &Fixture,
    package: &AppletPackage,
    authority: &coland_storage::AppletManagedDeviceAuthority,
) -> arkret_canonical::Timestamp {
    let service = ActorId::service(package.service_id.clone());
    let rows = fixture
        .state
        .test_persistence()
        .capability_grant_current_states()
        .snapshot_for_realm(&fixture.realm)
        .await
        .unwrap();
    for row in rows {
        if matches!(&row.value.subject,CapabilitySubject::Actor(actor) if actor==&service)
            && row
                .value
                .actions
                .iter()
                .any(|action| action == "ak.event.read")
            && row.value.status
                == arkret_models_kernel::governance::grant_constraint::CapabilityGrantStatus::Active
        {
            boxed_step(|| obligation_close_grant(fixture, &row.grant_id)).await;
        }
    }
    let deadline = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(15),
    );
    let mut temporal =
        GrantConstraint::new(GrantConstraintKind::Temporal, GrantConstraintEffect::Allow);
    temporal.expires_at = Some(deadline);
    let mut control = GrantConstraint::new(
        GrantConstraintKind::AuthorityControl,
        GrantConstraintEffect::Allow,
    );
    control.authority_regrant_allowed = Some(false);
    control.max_authority_depth = Some(1);
    control.allowed_managed_actor_roles = vec![ManagedActorRole::Bot];
    let parent = CapabilityGrantCreateBody {
        schema: arkret_wire::SchemaId::CAPABILITY_V1.into(),
        realm_id: Some(fixture.realm.clone()),
        issuer_id: ActorId::account(fixture.pcr.history.account.clone()),
        subject: CapabilitySubject::Actor(service.clone()),
        actions: vec!["ak.event.read".into()],
        resources: vec![arkret_wire::WireResourceSelector::realm(
            fixture.realm.clone(),
        )],
        constraints: vec![
            GrantConstraint::applet_authority(
                package.applet_id.clone(),
                service,
                package.registration_epoch.clone(),
            ),
            control,
            temporal,
        ]
        .into(),
        issuer_authority_refs: vec![IssuerAuthorityRef::RealmRoot {
            realm_id: fixture.realm.clone(),
            authority_event_ref: fixture.authority_event_ref.clone().unwrap(),
            authority_generation: 0,
        }],
        issued_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
    };
    let id = boxed_step(|| obligation_admin_grant(fixture, parent.clone())).await;
    let parent_sources = [(id, parent)];
    boxed_step(|| {
        obligation_terminal_child(fixture, package, &authority.actor_id, &parent_sources)
    })
    .await;
    deadline
}

async fn boundary_exact_floor_expiry(
    fixture: &Fixture,
    package: &AppletPackage,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    source: &(arkret_wire::StrandId, EventId),
) {
    let request = boxed_step(|| boundary_exact_current(fixture, authority, source)).await;
    let deadline = boxed_step(|| boundary_finite_read_parent(fixture, package, authority)).await;
    assert!(authority.expires_at > deadline + jiff::SignedDuration::from_secs(10));
    let mut positive = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(positive.status_code, Some(StatusCode::OK));
    let positive: arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody =
        positive.take_json().await.unwrap();
    let mut prepared = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(prepared.status_code, Some(StatusCode::OK));
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    boxed_step(|| boundary_wait_until(deadline)).await;
    assert!(
        prepared.take_bytes(None).await.is_err(),
        "prepared below-floor minimal current row must still require live read authority"
    );
    drop(prepared);
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/current-state/exact",
            ServiceOperationId::SelfCurrentStateReadExactV1,
            Some(json!(request)),
        )
    })
    .await;
    assert_eq!(refused.status_code, Some(StatusCode::NOT_FOUND));
    let problem: Value = refused.take_json().await.unwrap();
    assert!(problem.get("entry").is_none());
    assert!(problem.get("current_state").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
    assert!(matches!(
        positive,
        arkret_models_applet::exact_current_state::ExactCurrentStateReadResponseBody::Present { .. }
    ));
}

#[allow(
    clippy::too_many_arguments,
    reason = "The fixture keeps independent signed originals, accepted references and source-time coordinates explicit."
)]
pub(super) async fn realm_actor_mls_boundary(
    fixture: &Fixture,
    native: &super::realm_native_fixture::NativeService,
    package: &AppletPackage,
    candidate: &RealmActorCreatePayload,
    device: &DeviceId,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
    source: (arkret_wire::StrandId, EventId),
    case: BoundaryCase,
) {
    assert_eq!(&candidate.actor_id, &authority.actor_id);
    assert_eq!(device, &authority.device_id);
    if matches!(case, BoundaryCase::HumanPcrHandoff) {
        boxed_step(|| {
            boundary_human_pcr_handoff(fixture, package, candidate, device, authority, child)
        })
        .await;
        return;
    }
    let mut group =
        boxed_step(|| genesis(fixture, package, candidate, device, authority, child)).await;
    match case {
        BoundaryCase::WorkerPublicationBudget => {
            boxed_step(|| boundary_worker_publication_and_budget(fixture, authority)).await
        }
        BoundaryCase::HumanPcrHandoff => unreachable!("handled before MLS Genesis"),
        BoundaryCase::ClaimExpiry => {
            boxed_step(|| boundary_claim_expiry(fixture, package, authority, child, false)).await
        }
        BoundaryCase::QueryExpiry => {
            boxed_step(|| boundary_claim_expiry(fixture, package, authority, child, true)).await
        }
        BoundaryCase::EncryptedReadExpiry => {
            let _publication_journal = boxed_step(|| {
                boundary_publish_first_root(fixture, native, candidate, authority, &group)
            })
            .await;
            boxed_step(|| {
                boundary_encrypted_read_expiry(
                    fixture, package, candidate, authority, child, &source.0, &mut group,
                )
            })
            .await
        }
        BoundaryCase::ExactCurrentFloor => {
            boxed_step(|| boundary_exact_floor_expiry(fixture, package, authority, &source)).await
        }
    }
}

pub(super) async fn run_boundary(
    fixture: &Fixture,
    native: &super::realm_native_fixture::NativeService,
    package: &AppletPackage,
    candidate: &RealmActorCreatePayload,
    device: &DeviceId,
    source: (arkret_wire::StrandId, EventId),
    case: BoundaryCase,
) {
    let authority = fixture
        .state
        .test_persistence()
        .device_revocations()
        .applet_managed_device_authority(
            &candidate.actor_id,
            device,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    let child = boxed_step(|| business_grant(fixture, package, &candidate.actor_id)).await;
    boxed_step(|| {
        realm_actor_mls_boundary(
            fixture, native, package, candidate, device, &authority, &child, source, case,
        )
    })
    .await;
}

// #59. The only PCR here belongs to the genuine Human counterpart. The native
// requester retains its complete RealmActor identity and has no personal PCR.
async fn boundary_refresh_accepted_human_pcr(human: &mut Fixture) {
    let persistence = human.state.test_persistence();
    // Pin the serving Station and its actual self-event signer independently
    // of the Commit being checked. The durable Service document must publish
    // this exact method as an assertion method with the runtime's public key.
    let expected_method = human
        .state
        .service_verification_method("federation-fanout-key")
        .unwrap();
    let stored = human.state.stored_service_identity().await.unwrap();
    stored.validate().unwrap();
    assert_eq!(
        stored.identity.service_id,
        human.pcr.history.account.station_id
    );
    assert_eq!(stored.identity.did, human.state.service_did());
    assert_eq!(stored.did_document.id, stored.identity.did);
    assert!(
        stored
            .did_document
            .assertion_method
            .iter()
            .any(|method| method == expected_method.as_str())
    );
    let document: arkret_models_identity::W3cDidDocument =
        serde_json::from_value(serde_json::to_value(&stored.did_document).unwrap()).unwrap();
    let commit_key =
        arkret_identity::public_key_material_from_document(&document, &expected_method).unwrap();
    assert_eq!(
        commit_key.ed25519_bytes().unwrap(),
        human.state.station_verifying_key().to_bytes()
    );
    let history = &mut human.pcr.history;
    assert_eq!(history.events.len(), history.commits.len());
    let stream = history.commits[0].stream_ref.clone();
    let cached = history.commits.last().unwrap().clone();
    // A local fixture cache is never an authority source. Confirm its entire
    // prefix against the actual accepted originals before extending it.
    for (event, commit) in history.events.iter().zip(&history.commits) {
        let accepted = persistence
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&accepted.event, event);
        assert_eq!(&accepted.commit, commit);
    }
    let head = persistence
        .authority_commits()
        .stream_head(&stream)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(head.stream_ref, stream);
    assert!(head.stream_position >= cached.stream_position);
    let mut cursor = head.commit_id.clone();
    let mut missing = Vec::new();
    while cursor != cached.commit_id {
        assert!(
            missing.len() < 32,
            "bounded fixture PCR refresh must reach its accepted prefix"
        );
        let accepted = persistence
            .authority_commits()
            .committed_event_by_commit_id(&cursor)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(accepted.commit.commit_id, cursor);
        assert_eq!(accepted.commit.stream_ref, stream);
        assert!(accepted.commit.stream_position > cached.stream_position);
        assert_eq!(accepted.commit.event_ref, accepted.event.event_id);
        assert_eq!(
            accepted.event.actor_id,
            ActorId::account(history.account.clone())
        );
        assert_eq!(
            accepted.event.scope_ref,
            ScopeRef::Realm {
                realm_id: history.events[0]
                    .require_realm_id()
                    .expect("Realm event")
                    .clone()
            }
        );
        accepted.commit.validate_shape().unwrap();
        accepted.commit.validate_content_address().unwrap();
        let suite = accepted
            .event
            .require_realm_id()
            .expect("Realm fixture")
            .digest_suite_code()
            .digest_suite();
        accepted
            .event
            .verify_event_id_matches_content_with_digest_suite(suite)
            .unwrap();
        let proof = accepted.event.producer_proof.as_ref().unwrap();
        assert_eq!(
            proof.verification_method,
            history.device_verification_method
        );
        arkret_signatures::verify_ed25519_detached_jws_proof_with_digest_suite(
            proof,
            &arkret_signatures::EventProofBuilder::new()
                .envelope_bytes(&accepted.event)
                .unwrap(),
            &accepted.event.actor_id,
            &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
                bytes: SigningKey::from_bytes(&history.founding_device_signing_seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
            suite,
        )
        .unwrap();
        assert_eq!(
            accepted.commit.signature.verification_method,
            expected_method
        );
        arkret_signatures::detached_object::verify_detached_object_signature(
            &accepted.commit.signature,
            &arkret_canonical::unsigned_value(&accepted.commit, &["signature"]).unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            &commit_key,
        )
        .unwrap();
        cursor = accepted
            .commit
            .previous_commit_ref
            .clone()
            .expect("accepted PCR suffix must retain its previous Commit");
        missing.push(accepted);
    }
    for accepted in missing.into_iter().rev() {
        assert_eq!(
            accepted.commit.stream_position,
            history.commits.len() as u64
        );
        assert_eq!(
            accepted.commit.previous_commit_ref.as_ref(),
            Some(&history.commits.last().unwrap().commit_id)
        );
        history.events.push(accepted.event);
        history.commits.push(accepted.commit);
    }
    assert_eq!(history.commits.last().unwrap().commit_id, head.commit_id);
    assert_eq!(
        history.commits.last().unwrap().stream_position,
        head.stream_position
    );
}

async fn boundary_human_pcr_handoff(
    fixture: &Fixture,
    package: &AppletPackage,
    candidate: &RealmActorCreatePayload,
    device: &DeviceId,
    authority: &coland_storage::AppletManagedDeviceAuthority,
    child: &GrantId,
) {
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct ReaderPid {
        #[diesel(sql_type=diesel::sql_types::Integer)]
        pid: i32,
    }
    #[derive(diesel::QueryableByName)]
    struct PcrWriter {
        #[diesel(sql_type=diesel::sql_types::Integer)]
        pid: i32,
        #[diesel(sql_type=diesel::sql_types::Array<diesel::sql_types::Integer>)]
        blocked_by: Vec<i32>,
        #[diesel(sql_type=diesel::sql_types::Text)]
        realm_id: String,
        #[diesel(sql_type=diesel::sql_types::Text)]
        row_ctid: String,
        #[diesel(sql_type=diesel::sql_types::Text)]
        tuple_lock_mode: String,
        #[diesel(sql_type=diesel::sql_types::Text)]
        query: String,
    }
    #[derive(diesel::QueryableByName)]
    struct LockGraph {
        #[diesel(sql_type=diesel::sql_types::Jsonb)]
        payload: Value,
    }
    const IDLE_TRANSACTIONS: &str = "SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename=current_user AND pid<>pg_backend_pid() AND state='idle in transaction'";
    let mut human = boxed_step(|| {
        Fixture::new_at(
            fixture.pool.clone(),
            Some(fixture.state.config().public_base_url.clone()),
            Some([180; 32]),
        )
    })
    .await;
    assert_eq!(
        human.state.service_core_id(),
        fixture.state.service_core_id(),
        "counterpart must be a different accepted Human PCR at this Station"
    );
    assert_ne!(human.pcr.history.account, fixture.pcr.history.account);
    boxed_step(|| boundary_refresh_accepted_human_pcr(&mut human)).await;
    let human_persistence = human.state.test_persistence();
    let revoker = boxed_step(|| {
        human
            .pcr
            .admit_accepted_device(human_persistence.as_ref(), [181; 32])
    })
    .await
    .unwrap();
    assert_eq!(
        human
            .state
            .test_persistence()
            .device_revocations()
            .pcr_device_admission(
                &human.pcr.history.account,
                &human.pcr.history.founding_device_id,
                arkret_canonical::Timestamp::now()
            )
            .await
            .unwrap(),
        arkret_wire::AccountDeviceRevocationAdmissionDecision::Allow
    );
    // Both Accounts are hosted by this Station. The ordinary fixture Realm's
    // accepted join rule is public, so use the real Human's self-signed join;
    // recording a "remote" authority at its own Station would be invalid.
    let join = human.admin_event(
        EventKind::MemberState,
        ScopeRef::Realm {
            realm_id: fixture.realm.clone(),
        },
        json!(
            arkret_models_kernel::governance::membership_invite::MembershipPayload::join_realm(
                fixture.realm.clone(),
                ActorId::account(human.pcr.history.account.clone()),
            )
        ),
    );
    let join_body = json!(SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(join)
    ));
    let (status, value) = boxed_step(|| {
        human.admin_post(
            "/_arkret/self/events",
            ServiceOperationId::SelfEventsCommandSubmitV1.as_str(),
            &join_body,
            None,
        )
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual local Human joins the native requester's public Realm: {value}"
    );
    let joined: arkret_wire::AuthoritySubmitResponseBody = serde_json::from_value(value).unwrap();
    let arkret_wire::AuthoritySubmitResponseBody::Accepted { commit, .. } = joined else {
        panic!("local Human membership was not accepted")
    };
    // A native committer can add an existing Human's first leaf. The Human
    // joins before MLS Genesis and explicitly authorizes that device allocation.
    boxed_step(|| genesis(fixture, package, candidate, device, authority, child)).await;
    // Upload uses this Human's own true session/Device, not the native key.
    let reference = boxed_step(|| boundary_publish_human(&human)).await;
    let mut command = claim_request_with_lifetime(
        authority,
        &human,
        reference.as_str(),
        jiff::SignedDuration::from_mins(4),
    );
    use arkret_wire::{EndpointId, MlsJoinSigner, MlsLeafAllocation};
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(&command.intended_scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let method = human.pcr.history.device_verification_method.clone();
    let committer_method =
        DidUrl::new(format!("{}#{}", authority.native_did, authority.device_id)).unwrap();
    let mut grant = MlsLeafAllocation {
        nonce: arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
            rand::random::<[u8; 32]>(),
        ))
        .unwrap(),
        genesis_event_ref: current.genesis_event_ref,
        target_membership_commit_id: commit.commit_id.clone(),
        effective_scope: command.intended_scope.clone(),
        target: MlsJoinSigner {
            actor_id: ActorId::account(human.pcr.history.account.clone()),
            endpoint: EndpointId::Device {
                device_id: human.pcr.history.founding_device_id.clone(),
            },
            authorization_event_ref: human.pcr.history.events[1].event_id.clone(),
            verification_method: method.clone(),
        },
        committer: MlsJoinSigner {
            actor_id: authority.actor_id.clone(),
            endpoint: EndpointId::Device {
                device_id: authority.device_id.clone(),
            },
            authorization_event_ref: authority.authorization_ref.event_id.clone(),
            verification_method: committer_method.clone(),
        },
        issued_at: arkret_canonical::normalize_timestamp_canonical(
            arkret_canonical::Timestamp::now(),
        ),
        expires_at: command.expires_at,
        replaced_leaf: None,
        maintenance_authority_event_ref: None,
        signature: None,
    };
    grant.signature = Some(
        arkret_signatures::keypackages::sign_keypackage_signing_input(
            &human.pcr.history.founding_device_signing_seed,
            method.as_str(),
            &grant.signing_bytes().unwrap(),
        )
        .unwrap(),
    );
    command.target_membership_commit_id = Some(commit.commit_id);
    command.leaf_allocation = Some(Box::new(grant));
    sign_native_claim(&mut command, &committer_method);
    let mut monitor = fixture.pool.get().await.unwrap();
    let before_body = diesel::sql_query(IDLE_TRANSACTIONS)
        .load::<ReaderPid>(&mut monitor)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.pid)
        .collect::<std::collections::BTreeSet<_>>();
    let mut response = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(command)),
        )
    })
    .await;
    assert_eq!(response.status_code, Some(StatusCode::OK));
    let readers = diesel::sql_query(IDLE_TRANSACTIONS)
        .load::<ReaderPid>(&mut monitor)
        .await
        .unwrap();
    let readers: Vec<i32> = readers
        .into_iter()
        .map(|row| row.pid)
        .filter(|pid| !before_body.contains(pid))
        .collect();
    assert!(
        !readers.is_empty(),
        "real prepared response must retain its DB cut"
    );
    let counterpart_pcr = human.pcr.history.events[0]
        .require_realm_id()
        .expect("Realm event")
        .clone();
    assert_eq!(
        counterpart_pcr,
        human.pcr.unit.transactions[0]
            .event
            .require_realm_id()
            .expect("Realm fixture")
    );
    let (writer_phase, writer_phase_rx) = tokio::sync::watch::channel("not_started");
    let revoke = boxed_step(|| boundary_terminal_human_revoke(&human, &revoker, &writer_phase));
    tokio::pin!(revoke);
    let until = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut revoke_finished = false;
    let blocked = loop {
        let early = tokio::select! {
            _=&mut revoke=>true,
            _=tokio::time::sleep(std::time::Duration::from_millis(20))=>false,
        };
        if early {
            revoke_finished = true;
            break Err("actual Human revocation completed before body handoff");
        }
        let phase = *writer_phase_rx.borrow();
        // A real first PUT reaches the same PCR row with FOR SHARE before
        // the later revoke's UPDATE. Match the exact tuple, phase and body
        // blocker, never an unrelated wait or just the word FOR UPDATE.
        let writers = diesel::sql_query("SELECT a.pid,pg_blocking_pids(a.pid) AS blocked_by,t.realm_id,t.ctid::text AS row_ctid,l.mode AS tuple_lock_mode,a.query FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid CROSS JOIN realm_authorities t WHERE a.datname=current_database() AND a.usename=current_user AND a.pid<>pg_backend_pid() AND a.wait_event_type='Lock' AND t.realm_id=$2 AND l.locktype='tuple' AND l.relation='realm_authorities'::regclass AND l.page=split_part(trim(both '()' from t.ctid::text),',',1)::integer AND l.tuple=split_part(trim(both '()' from t.ctid::text),',',2)::integer AND pg_blocking_pids(a.pid) && $1::integer[] AND (($3='backup_put' AND a.query ILIKE '%FROM pcr_genesis_units p JOIN realm_authorities a%' AND a.query ILIKE '%FOR SHARE OF a%') OR ($3 IN ('pointer_commit','proposal_commit') AND a.query ILIKE '%SELECT realm_id FROM realm_authorities%' AND a.query ILIKE '%FOR UPDATE%'))")
            .bind::<diesel::sql_types::Array<diesel::sql_types::Integer>, _>(&readers)
            .bind::<diesel::sql_types::Text, _>(counterpart_pcr.as_str())
            .bind::<diesel::sql_types::Text, _>(phase)
            .load::<PcrWriter>(&mut monitor).await.unwrap();
        if writers.len() > 1 {
            break Err("multiple writers matched the exact counterpart PCR/body cut");
        }
        if let Some(writer) = writers.into_iter().next() {
            assert_eq!(writer.realm_id, counterpart_pcr.as_str());
            assert!(writer.blocked_by.iter().any(|pid| readers.contains(pid)));
            break Ok(json!({"writer_pid":writer.pid,"phase":phase,
                "body_pids":readers,"blocked_by":writer.blocked_by,
                "counterpart_pcr":writer.realm_id,"row_ctid":writer.row_ctid,
                "tuple_lock_mode":writer.tuple_lock_mode,"query":writer.query}));
        }
        if tokio::time::Instant::now() >= until {
            break Err("actual counterpart PCR writer never reached the held response cut");
        }
    };
    let graph = diesel::sql_query("SELECT jsonb_build_object('activity',coalesce((SELECT jsonb_agg(jsonb_build_object('pid',a.pid,'state',a.state,'wait_event_type',a.wait_event_type,'wait_event',a.wait_event,'query',a.query,'blocked_by',pg_blocking_pids(a.pid)) ORDER BY a.pid) FROM pg_stat_activity a WHERE a.datname=current_database() AND a.usename=current_user AND a.pid<>pg_backend_pid()),'[]'::jsonb),'locks',coalesce((SELECT jsonb_agg(jsonb_build_object('pid',l.pid,'locktype',l.locktype,'mode',l.mode,'granted',l.granted,'relation',l.relation::regclass::text,'page',l.page,'tuple',l.tuple,'transactionid',l.transactionid::text) ORDER BY l.pid,l.locktype,l.mode) FROM pg_locks l JOIN pg_stat_activity a ON a.pid=l.pid WHERE a.datname=current_database() AND a.usename=current_user AND a.pid<>pg_backend_pid()),'[]'::jsonb)) AS payload")
        .get_result::<LockGraph>(&mut monitor).await.unwrap();
    let phase = *writer_phase_rx.borrow();
    eprintln!(
        "W07 PCR body-handoff evidence: {}",
        json!({"phase":phase,
        "counterpart_pcr":counterpart_pcr,"body_pids":readers,
        "matched_writer":blocked.as_ref().ok(),"error":blocked.as_ref().err(),
        "graph":graph.payload})
    );
    drop(monitor);
    let received = response.take_json::<KeyPackagesClaimResponseBody>().await;
    drop(response);
    // Always release the held response before finishing this real writer.
    if !revoke_finished {
        tokio::time::timeout(std::time::Duration::from_secs(15), &mut revoke)
            .await
            .expect("Human security rotation remains blocked after body release");
    }
    blocked.unwrap();
    let received = received.unwrap();
    assert_eq!(
        human
            .state
            .test_persistence()
            .device_revocations()
            .pcr_device_admission(
                &human.pcr.history.account,
                &human.pcr.history.founding_device_id,
                arkret_canonical::Timestamp::now()
            )
            .await
            .unwrap(),
        arkret_wire::AccountDeviceRevocationAdmissionDecision::Revoked,
        "independent authoritative PCR reader must observe the real accepted command terminal, not merely a proposal or failed native replay"
    );
    assert_eq!(received.claims.len(), 1);
    assert_eq!(
        received.claims[0].actor_id,
        ActorId::account(human.pcr.history.account.clone())
    );
    assert_eq!(
        received.claims[0].device_id.as_ref(),
        Some(&human.pcr.history.founding_device_id)
    );
    let before = boxed_step(|| obligation_mls_footprint(fixture)).await;
    let mut refused = boxed_step(|| {
        boundary_native_response(
            fixture,
            &fixture.state,
            authority,
            "/_arkret/self/keys/keypackages/claim",
            ServiceOperationId::SelfKeysKeypackagesCommandClaimV1,
            Some(json!(command)),
        )
    })
    .await;
    assert_eq!(refused.status_code, Some(StatusCode::BAD_REQUEST));
    let problem: Value = refused.take_json().await.unwrap();
    assert_eq!(problem["type"], "https://arkret.org/problems/claim_failed");
    assert!(problem.get("claims").is_none());
    assert_eq!(
        boxed_step(|| obligation_mls_footprint(fixture)).await,
        before
    );
}

// Port of the former real Human SecurityRotation fixture. Accepted proposal
// plus command terminal are committed through the current typed store; later
// backup-erasure phases are deliberately not claimed as complete.
async fn boundary_terminal_human_revoke(
    fixture: &Fixture,
    other: &coland_test_support::pcr_genesis::AcceptedDevice,
    writer_phase: &tokio::sync::watch::Sender<&'static str>,
) {
    use arkret_models_crypto::*;
    use arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload;
    use arkret_models_kernel::events_payloads::key_backup::{
        ControllerBackupTrustAnchor, UnsignedKeyBackupActiveSeries,
    };
    use coland_storage::*;
    use ed25519_dalek::Signer as _;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let account = fixture.pcr.history.account.clone();
    let device = fixture.pcr.history.founding_device_id.clone();
    let authorizer = arkret_wire::DeviceId::new(other.authorization.device_id.clone()).unwrap();
    let sign_as_other = |mut event: Event| {
        event.producer_proof = None;
        coland_test_support::signed_event::sign_fixture_event(
            event,
            fixture.pcr.history.did.as_str(),
            authorizer.as_str(),
            other.signing_seed,
        )
    };
    let source: DeviceAuthorizePayload = serde_json::from_value(
        serde_json::to_value(&fixture.pcr.history.events.last().unwrap().payload).unwrap(),
    )
    .unwrap();
    let old_series =
        arkret_wire::BackupSeriesId::new(format!("ak:backup_series:{}", uuid::Uuid::now_v7()))
            .unwrap();
    let new_series =
        arkret_wire::BackupSeriesId::new(format!("ak:backup_series:{}", uuid::Uuid::now_v7()))
            .unwrap();
    let backup = |series: &arkret_wire::BackupSeriesId| {
        let mut backup: KeyBackup = serde_json::from_value(json!({
            "backup_id":format!("ak:backup:{}",uuid::Uuid::now_v7()),"actor_id":ActorId::account(account.clone()),
            "backup_version":"kb_1","created_at":arkret_canonical::format_timestamp_canonical(at),"series_id":series,"series_sequence":0,
            "encryption":{"recipient_kind":"secret_storage_key","recipient_key_ref":"source-history-fixture-key","aead":{"name":"xchacha20_poly1305","nonce":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}},
            "contents":[{"item_kind":"recovery_key_share","secret_id":"device-source-history"}],
            "ciphertext":"AAAA",
            "signature_proof":{"device_id":other.authorization.device_id,"verification_method":other.verification_method,"signature_algorithm":"Ed25519","signature":"AA","device_authorize_event_id":other.authorization.authorization_ref.event_id}
        })).unwrap();
        let signature = SigningKey::from_bytes(&other.signing_seed)
            .sign(&backup.signing_payload_bytes().unwrap());
        backup.signature_proof.signature = arkret_wire::Base64UrlString::new(
            arkret_canonical::base64url_encode(signature.to_bytes()),
        )
        .unwrap();
        backup.validate().unwrap();
        backup
    };
    let old = backup(&old_series);
    let new = backup(&new_series);
    let persistence = fixture.state.test_persistence();
    let _ = writer_phase.send_replace("backup_put");
    persistence
        .key_backups()
        .put(
            old.backup_id.to_string(),
            serde_json::to_value(&old).unwrap(),
        )
        .await
        .unwrap();
    let pointer = |series: &arkret_wire::BackupSeriesId, epoch, replaces, head| {
        let unsigned = UnsignedKeyBackupActiveSeries::new(
            ActorId::account(account.clone()),
            BackupKind::SecretStorage,
            series.clone(),
            epoch,
            replaces,
            head,
            at,
            other.verification_method.clone(),
            ControllerBackupTrustAnchor {
                authorize_event_id: other.authorization.authorization_ref.event_id.clone(),
                generation_ref: source.authorized_device_generation,
            },
        )
        .unwrap();
        let signature = SigningKey::from_bytes(&other.signing_seed)
            .sign(&unsigned.signing_payload_bytes().unwrap());
        let payload = unsigned
            .attach_signature(
                arkret_wire::Base64UrlString::new(arkret_canonical::base64url_encode(
                    signature.to_bytes(),
                ))
                .unwrap(),
            )
            .unwrap();
        sign_as_other(
            fixture.admin_event(
                EventKind::KeyBackupActiveSeries,
                ScopeRef::Realm {
                    realm_id: fixture.pcr.unit.transactions[0]
                        .event
                        .require_realm_id()
                        .expect("Realm fixture"),
                },
                serde_json::to_value(payload).unwrap(),
            ),
        )
    };
    let store = PgAuthorityCommitStore {
        pool: fixture.pool.clone(),
    };
    let stream = fixture.pcr.unit.transactions[1].commit.stream_ref.clone();
    let _ = writer_phase.send_replace("pointer_read_head");
    let head = store.stream_head(&stream).await.unwrap().unwrap();
    let _ = writer_phase.send_replace("pointer_prepare");
    let initial_pointer = pointer(&old_series, 1, vec![], head.commit_id);
    let transaction = coland_services::authority_commit::AuthorityCommitApplication::new(
        coland_services::persistence::PersistenceHandle::from_shared(
            fixture.state.test_persistence(),
        ),
        0,
    )
    .prepare_self_event_transaction(
        &initial_pointer,
        &fixture.state.service_core_id(),
        fixture
            .state
            .service_verification_method("station-signing")
            .unwrap(),
        fixture.state.station_signing_key().as_ref(),
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )
    .await
    .unwrap();
    let _ = writer_phase.send_replace("pointer_commit");
    persistence
        .key_backups()
        .commit_active_series_pointer(KeyBackupActiveSeriesCommitWrite {
            queued_at: transaction.commit.committed_at,
            commit: transaction,
        })
        .await
        .unwrap();
    let _ = writer_phase.send_replace("revoke_prepare");
    let revoke = sign_as_other(fixture.admin_event(EventKind::DeviceRevoke,ScopeRef::Realm {realm_id:stream.require_realm_id().expect("Realm fixture").clone()},json!({"device_id":device,"revoked_by":authorizer,"revoked_at":arkret_canonical::format_timestamp_canonical(at),"reason":"security_rotation"})));
    let transaction = coland_services::authority_commit::AuthorityCommitApplication::new(
        coland_services::persistence::PersistenceHandle::from_shared(
            fixture.state.test_persistence(),
        ),
        0,
    )
    .prepare_self_event_transaction(
        &revoke,
        &fixture.state.service_core_id(),
        fixture
            .state
            .service_verification_method("station-signing")
            .unwrap(),
        fixture.state.station_signing_key().as_ref(),
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now()),
    )
    .await
    .unwrap();
    let covering = transaction.commit.clone();
    let active = pointer(
        &new_series,
        2,
        vec![old_series.clone()],
        covering.commit_id.clone(),
    );
    let plan = SecurityRotationTransactionCreateRequestBody::from_prepared_rotations(
        arkret_wire::TransactionId::new(format!("ak:transaction:{}", uuid::Uuid::now_v7()))
            .unwrap(),
        account.clone(),
        authorizer,
        at + jiff::SignedDuration::from_hours(1),
        PreparedEventUnit::new(
            arkret_canonical::DigestSuite::Sha256,
            arkret_wire::EventAdmissionSubmission::new(revoke.clone()),
        )
        .unwrap(),
        Hash::new(arkret_canonical::sha256_digest(
            b"new-fixture-storage-secret",
        ))
        .unwrap(),
        vec![BackupRotationPlan {
            binding: BackupRotationBinding {
                backup_kind: BackupRotationKind::SecretStorage,
                previous_series_id: old_series,
                new_series_id: new_series,
                new_backups: vec![BackupObjectRef {
                    backup_id: new.backup_id.clone(),
                    ciphertext_digest: new.ciphertext_digest.clone(),
                }],
                active_series_event_id: active.event_id.clone(),
                old_backups: vec![BackupObjectRef {
                    backup_id: old.backup_id,
                    ciphertext_digest: old.ciphertext_digest,
                }],
            },
            new_backup_envelopes: vec![new],
            active_series_unit: PreparedEventUnit::new(
                arkret_canonical::DigestSuite::Sha256,
                arkret_wire::EventAdmissionSubmission::new(active),
            )
            .unwrap(),
        }],
    )
    .unwrap();
    let (initial, canonical_request) = SecurityTransactionCreateRequestBody::SecurityRotation(
        coland_test_support::approve_test_rotation(plan),
    )
    .into_rotation_resource(at)
    .unwrap();
    let id = initial.transaction_id().clone();
    let _ = writer_phase.send_replace("rotation_create");
    persistence
        .security_transactions()
        .create(SecurityTransactionRecord {
            resource: initial.clone(),
            canonical_request: canonical_request.clone(),
        })
        .await
        .unwrap();
    let arkret_models_crypto::SecurityTransaction::SecurityRotation(mut initial) = initial else {
        unreachable!("this fixture created a Rotation resource");
    };
    initial.revoke_proposal = Some(SecurityRotationRevokeProposal {
        proposal_event_id: revoke.event_id.clone(),
        covering_commit_id: covering.commit_id.clone(),
    });
    let _ = writer_phase.send_replace("proposal_commit");
    persistence
        .security_transactions()
        .commit_revoke_proposal(RevokeProposalCommitWrite {
            transaction: SecurityTransactionRecord {
                resource: arkret_models_crypto::SecurityTransaction::SecurityRotation(initial),
                canonical_request,
            },
            queued_at: covering.committed_at,
            commit: transaction,
        })
        .await
        .unwrap();
    let _ = writer_phase.send_replace("read_terminal");
    let mut terminal = persistence
        .security_transactions()
        .get(id.as_str())
        .await
        .unwrap()
        .unwrap();
    let decided_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    terminal
        .rotation_mut()
        .unwrap()
        .accepted_steps
        .push(AcceptedSecurityTransactionStep {
            acceptor: SecurityTransactionAcceptor::Principal {
                principal_id: fixture.state.service_core_id(),
            },
            accepted_at: decided_at,
        });
    terminal.rotation_mut().unwrap().revoke_command_outcome =
        Some(SecurityRotationRevokeCommandOutcome {
            proposal_event_id: revoke.event_id,
            covering_commit_id: covering.commit_id,
            outcome: SecurityRotationRevokeCommandDecision::Accepted,
            decided_at,
        });
    let _ = writer_phase.send_replace("terminal_commit");
    persistence
        .security_transactions()
        .commit_revoke_command_terminal(RevokeCommandTerminalWrite {
            step_outcome: Some(SecurityTransactionStepOutcomeRecord {
                transaction_id: id.to_string(),
                step: SecurityTransactionStep::Revoke,
                canonical_request: terminal.canonical_request.clone(),
                response: serde_json::to_value(&terminal.resource).unwrap(),
                participant_outcome: None,
            }),
            transaction: terminal,
        })
        .await
        .unwrap();
    let _ = writer_phase.send_replace("completed");
}

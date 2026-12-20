// Included inside the real Realm actor fixture so these checks share its
// original Service creation, control-signed Device and authenticated HTTP path.

pub(super) async fn native_business_footprint(fixture: &Fixture) -> Value {
    use diesel::sql_types::Jsonb;
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = Jsonb)]
        value: Value,
    }
    let mut connection = fixture.pool.get().await.unwrap();
    let mut result = serde_json::Map::new();
    for table in [
        "canonical_events",
        "stream_commits",
        "realm_actor_creations",
        "realm_ghost_current_states",
        "realm_actor_current_states",
        "realm_actor_private_signer_facts",
        "realm_actor_operation_outcomes",
        "applet_authoring_completions",
        "principal_resolutions",
        "accounts",
        "pcr_device_generation_current_states",
        "capability_quota_counters",
        "capability_quota_buckets",
        "capability_quota_consumptions",
        "peer_keypackage_claims",
        "keypackage_claim_welcome_bindings",
        "realm_keypackage_claim_sources",
        "keypackage_claim_sources",
        "member_state_current_states",
        "actor_profile_current_states",
        "applet_managed_identities",
        "management_review_requests",
    ] {
        let row = diesel::sql_query(format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb) AS value FROM {table} r"
        ))
        .get_result::<Row>(&mut connection)
        .await
        .unwrap();
        result.insert(table.to_owned(), row.value);
    }
    Value::Object(result)
}

async fn realm_device_transport_refusals(
    fixture: &Fixture,
    candidate: &RealmActorCreatePayload,
    original_metadata: &arkret_models_applet::AppletManagedDeviceMetadata,
    original_request: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
    original: &coland_storage::CommittedEventRecord,
) {
    let authority = fixture
        .state
        .test_persistence()
        .device_revocations()
        .applet_managed_device_authority(
            &candidate.actor_id,
            &original_metadata.device_id,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(authority.actor_id, candidate.actor_id);
    assert!(authority.actor_id.as_account_id().is_none());
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
    let method = DidUrl::new(format!("did:key:{fingerprint}#{fingerprint}")).unwrap();
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    for fault in [
        "wrong_destination",
        "changed_body",
        "wrong_signature",
        "expired_signature",
        "mixed_credentials",
        "wrong_authorization",
        "unknown_device",
        "wrong_applet",
    ] {
        let mut metadata = original_metadata.clone();

        match fault {
            "wrong_authorization" => {
                metadata.authorization_event_id =
                    EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0xb1; 32]);
            }
            "unknown_device" => {
                metadata.device_id =
                    arkret_wire::DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7()))
                        .unwrap();
            }
            "wrong_applet" => {
                metadata.applet_id =
                    AppletId::new(format!("ak:applet:{}", uuid::Uuid::now_v7())).unwrap();
            }
            _ => {}
        }
        let (status, problem) = managed_device_post_with_fault(
            fixture,
            &metadata,
            &method,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
            &json!(original_request),
            &[79; 32],
            Some(fault),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{fault}: {problem}");
        let expected_problem = match fault {
            "wrong_destination" | "changed_body" | "wrong_signature" => "http_signature_invalid",
            "expired_signature" => "signature_window_invalid",
            _ => "unauthenticated",
        };
        assert_eq!(
            problem["type"],
            format!("https://arkret.org/problems/{expected_problem}"),
            "{fault}"
        );
        assert_eq!(
            boxed_step(|| native_business_footprint(fixture)).await,
            before,
            "{fault}"
        );
    }
    // The transport signs the exact bytes. Only the complete producer Event
    // exceeds its budget; its enclosing operation still fits.
    let mut oversized = json!(original_request);
    oversized["event"]["payload"]["x_padding"] = json!("");
    let original_size = arkret_canonical::canonical_json_bytes(&oversized["event"])
        .unwrap()
        .len();
    oversized["event"]["payload"]["x_padding"] =
        json!("a".repeat(arkret_wire::MAX_EVENT_ENVELOPE_BYTES + 1 - original_size));
    let (status, problem) = managed_device_post(
        fixture,
        original_metadata,
        &method,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &oversized,
        &[79; 32],
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{problem}");
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/payload_too_large"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );

    let (status, problem) = managed_device_post_with_fault(
        fixture,
        original_metadata,
        &method,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(original_request),
        &[79; 32],
        Some("replay_signature"),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "Device signature replay: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/http_signature_invalid"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );

    // A new valid HTTP proof recovers the original accepted join and Commit.
    let (status, replay) = managed_device_post(
        fixture,
        original_metadata,
        &method,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(original_request),
        &[79; 32],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "real native exact replay: {replay}");
    let recovered = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&original.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.event, original.event);
    assert_eq!(recovered.commit, original.commit);
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
    boxed_step(|| {
        realm_device_physical_expiry_refuses_current_http(fixture, candidate, original_request)
    })
    .await;
}

async fn realm_device_physical_expiry_refuses_current_http(
    fixture: &Fixture,
    candidate: &RealmActorCreatePayload,
    original_request: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
) {
    let source = fixture
        .state
        .test_persistence()
        .authority_commits()
        .applet_realm_actor_creations(&fixture.realm, &candidate.applet_id, None)
        .await
        .unwrap()
        .into_iter()
        .find(|original| original.event.payload.get("actor_id") == Some(&json!(candidate.actor_id)))
        .expect("real accepted Realm actor creation");
    let expires_at = arkret_canonical::normalize_timestamp_canonical(
        arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_secs(5),
    );
    let device = boxed_step(|| {
        authorize_device_until(
            fixture,
            candidate,
            &source.commit,
            80,
            &["ak.applet.join", "ak.message.create"],
            Some(expires_at),
        )
    })
    .await;
    let authority = fixture
        .state
        .test_persistence()
        .device_revocations()
        .applet_managed_device_authority(
            &candidate.actor_id,
            &device,
            arkret_canonical::Timestamp::now(),
        )
        .await
        .unwrap()
        .expect("Device must actually be admitted before expiry");
    assert!(arkret_canonical::Timestamp::now() < expires_at);
    let metadata = arkret_models_applet::AppletManagedDeviceMetadata {
        actor_id: candidate.actor_id.clone(),
        device_id: device,
        authorization_event_id: authority.authorization_ref.event_id,
        applet_id: candidate.applet_id.clone(),
        effective_scope: candidate.creation_scope.clone(),
    };
    let fingerprint = arkret_canonical::ed25519_pubkey_to_did_key_multibase(&authority.public_key);
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    tokio::time::sleep(
        std::time::Duration::try_from(expires_at - arkret_canonical::Timestamp::now())
            .unwrap_or_default()
            + std::time::Duration::from_millis(30),
    )
    .await;
    // A newly signed transport proof cannot revive the physically expired
    // accepted Device, even while the original Event remains historical fact.
    let (status, problem) = managed_device_post(
        fixture,
        &metadata,
        &DidUrl::new(format!("did:key:{fingerprint}#{fingerprint}")).unwrap(),
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(original_request),
        &[80; 32],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "expired current Device: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/unauthenticated"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
}

async fn realm_creation_writer_failure_rolls_back(
    fixture: &Fixture,
    package: &AppletPackage,
    original_request: &Value,
) {
    use diesel_async::SimpleAsyncConnection as _;
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    for table in ["realm_actor_current_states", "applet_authoring_completions"] {
        {
            let mut connection = fixture.pool.get().await.unwrap();
            connection.batch_execute(&format!(
            "CREATE FUNCTION test_realm_actor_creation_writer_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'actual Realm actor current writer failure'; END $$; CREATE TRIGGER test_realm_actor_creation_writer_failure BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION test_realm_actor_creation_writer_failure();"
        )).await.unwrap();
        }
        let (status, problem) = fixture
            .service_post(
                package,
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                original_request,
                "actual-realm-actor-writer-failure",
            )
            .await;
        {
            let mut connection = fixture.pool.get().await.unwrap();
            connection.batch_execute(&format!("DROP TRIGGER test_realm_actor_creation_writer_failure ON {table}; DROP FUNCTION test_realm_actor_creation_writer_failure();")).await.unwrap();
        }
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "writer failure: {problem}"
        );
        assert_eq!(
            problem["type"],
            "https://arkret.org/problems/internal_error"
        );
        assert_eq!(
            boxed_step(|| native_business_footprint(fixture)).await,
            before,
            "the actual writer must roll back queued original, Commit, creation, private current and quota together"
        );
    }
}

async fn realm_creation_quota_grant(fixture: &Fixture, source: &Event) -> arkret_wire::GrantId {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    let mut payload: arkret_models_kernel::events_payloads::capability::CapabilityGrantPayload =
        serde_json::from_value(json!(source.payload)).unwrap();
    payload.grant.constraints.make_present().push(
        serde_json::from_value(json!({
            "constraint_kind":"quota","constraint_subkind":"rate","effect":"allow",
            "max_operation_count":1,"period_ms":86400000,"constraint_scope":"per_realm"
        }))
        .unwrap(),
    );
    payload.grant.issued_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let event = fixture.admin_event(
        EventKind::CapabilityGrant,
        source.scope_ref.clone(),
        json!(payload),
    );
    let grant = arkret_wire::GrantId::from_event_id(&event.event_id);
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    let (status, outcome) = fixture
        .admin_post(
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            None,
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual creation quota grant: {outcome}"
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
    grant
}

async fn realm_creation_uniqueness_refuses_new_originals(
    fixture: &Fixture,
    package: &AppletPackage,
    registration: &EventId,
    original_grant: &Event,
    winner: &RealmActorCreatePayload,
    original: &coland_storage::CommittedEventRecord,
    manager_archive: &FixtureManagerArchive,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    let grant = arkret_wire::GrantId::from_event_id(&original_grant.event_id);
    assert!(
        original_grant.payload["grant"]["constraints"]
            .as_array()
            .is_none_or(|constraints| constraints.iter().all(|c| c["constraint_kind"] != "quota"))
    );
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let (mut candidate, signer) = realm_candidate(
        package,
        &fixture.realm,
        registration,
        &grant,
        manager_archive,
    );
    assert_ne!(candidate.actor_id, winner.actor_id);
    candidate.request_id = winner.request_id.clone();
    candidate.control_signature = sign_detached_object(
        &candidate.creation_transcript(),
        DetachedSignatureContext::RealmActorCreation,
        candidate.control_method_kid.clone(),
        candidate.control_signature.created_at,
        &SigningKey::from_bytes(&[33; 32]),
    )
    .unwrap();
    arkret_identity::verify_realm_actor_initial_resolution(
        &candidate,
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    let event = arkret_identity::managed_actor_authoring::author_realm_actor_create(
        candidate.clone(),
        arkret_canonical::DigestSuite::Sha256,
        candidate.control_signature.created_at,
        &signer,
    )
    .unwrap();
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    request.validate().unwrap();
    let (status, problem) = fixture
        .service_post(
            package,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            "occupied-request",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "request uniqueness: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/duplicate_conflict"
    );
    assert!(
        fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "a different signed request original leaves no identity/current/fact/Commit/quota/completion"
    );
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(original.event.clone()),
    );
    let (status, body) = fixture
        .service_post(
            package,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            "occupied-keys-winner-exact-retry",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "original retry after conflicts: {body}"
    );
    let replay = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&original.event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(replay.event, original.event);
    assert_eq!(replay.commit, original.commit);
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
}

async fn realm_device_wrong_possession_is_rejected(
    fixture: &Fixture,
    candidate: &RealmActorCreatePayload,
    correct: &arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload,
    metadata: &RealmActorControlHttpMetadata,
    at: arkret_canonical::Timestamp,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    use ed25519_dalek::Signer as _;
    arkret_signatures::verify_realm_device_authorize_possession(correct, &candidate.actor_id)
        .unwrap();
    boxed_step(|| {
        realm_device_noncanonical_expiry_is_rejected(fixture, candidate, correct, metadata, at)
    })
    .await;
    let mut bad = correct.clone();
    let input = bad
        .realm_device_possession_signature_input(&candidate.actor_id)
        .unwrap();
    bad.device_signature = serde_json::from_value(json!(arkret_canonical::base64url_encode(
        SigningKey::from_bytes(&[91; 32]).sign(&input).to_bytes(),
    )))
    .unwrap();
    assert!(
        arkret_signatures::verify_realm_device_authorize_possession(&bad, &candidate.actor_id)
            .is_err()
    );
    let intent =
        arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::DeviceAuthorize>::new(
            ScopeRef::RealmControl {
                realm_id: fixture.realm.clone(),
            },
            candidate.actor_id.clone(),
            bad,
        )
        .unwrap()
        .with_applet_id(candidate.applet_id.clone())
        .into_intent(at)
        .unwrap();
    let mut authored = intent
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    let signer = Ed25519PayloadSigner::new(
        SigningKey::from_bytes(&[33; 32]),
        candidate.initial_resolution.did.clone(),
        candidate.control_method_kid.clone(),
    );
    arkret_signatures::sign_event(
        &mut authored,
        &signer,
        arkret_signatures::SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    let event = authored.into_event();
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    request.validate().unwrap();
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let (status, problem) = control_post(
        fixture,
        metadata,
        &candidate.control_method_kid,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(request),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "inner Device possession: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/failed_precondition"
    );
    assert!(
        fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "wrong inner PoP cannot retain Device current, Event, Commit, signer fact or quota"
    );
}

async fn realm_device_noncanonical_expiry_is_rejected(
    fixture: &Fixture,
    candidate: &RealmActorCreatePayload,
    correct: &arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload,
    metadata: &RealmActorControlHttpMetadata,
    at: arkret_canonical::Timestamp,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    let mut payload = serde_json::to_value(correct).unwrap();
    let canonical = payload["expires_at"].as_str().unwrap().to_owned();
    // The valid PoP binds this same millisecond. A loose receiver would accept
    // the finer spelling, then produce a current that differs from its source.
    payload["expires_at"] = json!(format!("{}001Z", canonical.strip_suffix('Z').unwrap()));
    assert!(
        serde_json::from_value::<
            arkret_models_kernel::events_payloads::device_identity::DeviceAuthorizePayload,
        >(payload.clone())
        .is_err()
    );
    let mut event = arkret_wire::test_support::raw_event_for_actor_at(
        EventKind::DeviceAuthorize.as_str(),
        ScopeRef::RealmControl {
            realm_id: fixture.realm.clone(),
        },
        candidate.actor_id.clone(),
        payload,
        at,
    )
    .unwrap();
    event.applet_id = Some(candidate.applet_id.clone());
    event.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        event,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    arkret_signatures::sign_event(
        &mut authored,
        &Ed25519PayloadSigner::new(
            SigningKey::from_bytes(&[33; 32]),
            candidate.initial_resolution.did.clone(),
            candidate.control_method_kid.clone(),
        ),
        arkret_signatures::SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    let event = authored.into_event();
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    let metadata = metadata.clone();
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let (status, problem) = control_post(
        fixture,
        &metadata,
        &candidate.control_method_kid,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(request),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "a valid control proof cannot admit a noncanonical Device expiry: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/schema_violation"
    );
    assert!(
        fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "expiry parsing must fail before retaining any Device or accepted original"
    );
}

async fn realm_creation_quota_exhaustion(
    fixture: &Fixture,
    package: &AppletPackage,
    registration: &EventId,
    grant: &arkret_wire::GrantId,
    manager_archive: &FixtureManagerArchive,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let counters = before["capability_quota_counters"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|row| row["grant_id"] == json!(grant))
        .collect::<Vec<_>>();
    assert_eq!(
        counters.len(),
        1,
        "the accepted original spends exactly one real quota counter"
    );
    assert_eq!(counters[0]["consumed"], 1);
    assert_eq!(
        before["capability_quota_consumptions"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["grant_id"] == json!(grant))
            .count(),
        1,
        "the exact accepted retry cannot create another quota identity"
    );
    let (candidate, signer) = realm_candidate(
        package,
        &fixture.realm,
        registration,
        grant,
        manager_archive,
    );
    let mut value = json!(candidate);
    value.as_object_mut().unwrap().remove("control_signature");
    value["request_id"] = json!(arkret_wire::new_prefixed_uuid7("ak:request:"));
    let transcript: RealmActorCreationTranscript = serde_json::from_value(value.clone()).unwrap();
    value["control_signature"] = json!(
        sign_detached_object(
            &transcript,
            DetachedSignatureContext::RealmActorCreation,
            candidate.control_method_kid.clone(),
            candidate.control_signature.created_at,
            &SigningKey::from_bytes(&[33; 32]),
        )
        .unwrap()
    );
    let candidate: RealmActorCreatePayload = serde_json::from_value(value).unwrap();
    arkret_identity::verify_realm_actor_initial_resolution(
        &candidate,
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    retain_candidate_preview(fixture, package, &candidate).await;
    let event = arkret_identity::managed_actor_authoring::author_realm_actor_create(
        candidate.clone(),
        arkret_canonical::DigestSuite::Sha256,
        candidate.control_signature.created_at,
        &signer,
    )
    .unwrap();
    let request =
        SelfAuthoritySubmitRequestBody::Event(arkret_wire::EventAdmissionSubmission::new(event));
    request.validate().unwrap();
    let (status, problem) = fixture
        .service_post(
            package,
            "/_arkret/self/events",
            arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
            &json!(request),
            "realm-actor-creation-quota-exhausted",
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "second real creation after exhausted quota: {problem}"
    );
    assert_eq!(problem["type"], "https://arkret.org/problems/rate_limited");
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "a second valid creation cannot retain identity/current/source/Commit or spend quota after refusal"
    );
}

async fn realm_profile_control_and_writer_atomicity(
    fixture: &Fixture,
    candidate: &RealmActorCreatePayload,
    creation_commit: &arkret_wire::StreamCommit,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    use arkret_models_kernel::events_payloads::actor_profile::ActorProfileCreatePayload;
    use diesel_async::SimpleAsyncConnection as _;
    let at = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let payload: ActorProfileCreatePayload = serde_json::from_value(json!({"object": {
        "actor_id":candidate.actor_id,
        "actor_kind": match candidate.actor_role {
            RealmActorCreatePayloadActorRole::Bot => "bot",
        },
        "display_name":"Original Realm actor private Profile"
    }}))
    .unwrap();
    let intent =
        arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::ProfileCreate>::new(
            ScopeRef::RealmControl {
                realm_id: fixture.realm.clone(),
            },
            candidate.actor_id.clone(),
            payload,
        )
        .unwrap()
        .with_applet_id(candidate.applet_id.clone())
        .into_intent(at)
        .unwrap();
    let mut authored = intent
        .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
        .unwrap();
    arkret_signatures::sign_event(
        &mut authored,
        &Ed25519PayloadSigner::new(
            SigningKey::from_bytes(&[33; 32]),
            candidate.initial_resolution.did.clone(),
            candidate.control_method_kid.clone(),
        ),
        arkret_signatures::SignEventOptions::new().with_created_at(at),
    )
    .unwrap();
    let event = authored.into_event();
    assert!(event.executed_by.is_none());
    assert!(event.authorization_ref.is_none());
    let request = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(event.clone()),
    );
    request.validate().unwrap();
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    {
        let mut conn = fixture.pool.get().await.unwrap();
        conn.batch_execute("CREATE FUNCTION test_realm_profile_writer_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'actual Realm Profile writer failure'; END $$; CREATE TRIGGER test_realm_profile_writer_failure BEFORE INSERT ON realm_actor_current_states FOR EACH ROW WHEN (NEW.selector->>'kind'='realm_actor_profile') EXECUTE FUNCTION test_realm_profile_writer_failure();").await.unwrap();
    }
    let (status, problem) =
        boxed_step(|| realm_profile_post(fixture, candidate, creation_commit, &request)).await;
    {
        let mut conn = fixture.pool.get().await.unwrap();
        conn.batch_execute("DROP TRIGGER test_realm_profile_writer_failure ON realm_actor_current_states; DROP FUNCTION test_realm_profile_writer_failure();").await.unwrap();
    }
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Profile current writer: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/internal_error"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "Profile current writer failure must roll back Event, Commit, signer fact and quota together"
    );
    let (status, accepted) =
        boxed_step(|| realm_profile_post(fixture, candidate, creation_commit, &request)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual control-signed Profile: {accepted}"
    );
    let original = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(original.event, event);
    assert_eq!(original.commit.stream_ref, creation_commit.stream_ref);
    let after = boxed_step(|| native_business_footprint(fixture)).await;
    let (status, replay) =
        boxed_step(|| realm_profile_post(fixture, candidate, creation_commit, &request)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "exact Profile original recovery: {replay}"
    );
    let outcome: arkret_models_kernel::authority_commit::SelfAuthoritySubmitResponseBody =
        serde_json::from_value(replay).unwrap();
    outcome.validate_for_request(&request).unwrap();
    let recovered = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recovered.event, original.event);
    assert_eq!(recovered.commit, original.commit);
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        after
    );
    boxed_step(|| {
        realm_profile_update_source_failure_and_cas(fixture, candidate, creation_commit, &original)
    })
    .await;
}

async fn realm_profile_update_source_failure_and_cas(
    fixture: &Fixture,
    candidate: &RealmActorCreatePayload,
    creation_commit: &arkret_wire::StreamCommit,
    original: &coland_storage::CommittedEventRecord,
) {
    use arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody;
    use arkret_models_kernel::events_payloads::actor_profile::ActorProfileUpdatePayload;
    use diesel_async::SimpleAsyncConnection as _;
    let make_update = |label: &str| {
        let at =
            arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
        let payload: ActorProfileUpdatePayload = serde_json::from_value(json!({
            "actor_profile_id":arkret_wire::ActorProfileId::from_event_id(&original.event.event_id),
            "patch":{"display_name":label},
            "expected_commit_id":original.commit.commit_id
        }))
        .unwrap();
        let intent =
            arkret_event_draft::TypedEventDraft::<arkret_wire::event_spec::ProfileUpdate>::new(
                ScopeRef::RealmControl {
                    realm_id: fixture.realm.clone(),
                },
                candidate.actor_id.clone(),
                payload,
            )
            .unwrap()
            .with_applet_id(candidate.applet_id.clone())
            .into_intent(at)
            .unwrap();
        let mut authored = intent
            .author_with_digest_suite(arkret_canonical::DigestSuite::Sha256)
            .unwrap();
        arkret_signatures::sign_event(
            &mut authored,
            &Ed25519PayloadSigner::new(
                SigningKey::from_bytes(&[33; 32]),
                candidate.initial_resolution.did.clone(),
                candidate.control_method_kid.clone(),
            ),
            arkret_signatures::SignEventOptions::new().with_created_at(at),
        )
        .unwrap();
        SelfAuthoritySubmitRequestBody::Event(arkret_wire::EventAdmissionSubmission::new(
            authored.into_event(),
        ))
    };
    let request = make_update("Current Realm Profile successor");
    request.validate().unwrap();
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    {
        let mut conn = fixture.pool.get().await.unwrap();
        conn.batch_execute("CREATE FUNCTION test_realm_profile_source_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'actual Realm Profile source writer failure'; END $$; CREATE TRIGGER test_realm_profile_source_failure BEFORE INSERT ON realm_actor_private_signer_facts FOR EACH ROW EXECUTE FUNCTION test_realm_profile_source_failure();").await.unwrap();
    }
    let (status, problem) =
        boxed_step(|| realm_profile_post(fixture, candidate, creation_commit, &request)).await;
    {
        let mut conn = fixture.pool.get().await.unwrap();
        conn.batch_execute("DROP TRIGGER test_realm_profile_source_failure ON realm_actor_private_signer_facts; DROP FUNCTION test_realm_profile_source_failure();").await.unwrap();
    }
    assert_eq!(
        status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "Profile source retention: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/internal_error"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before,
        "retained source failure after the typed current write must roll the entire successor back"
    );
    let (status, successor) =
        boxed_step(|| realm_profile_post(fixture, candidate, creation_commit, &request)).await;
    assert_eq!(
        status,
        StatusCode::OK,
        "exact successor after rollback: {successor}"
    );
    let after = boxed_step(|| native_business_footprint(fixture)).await;
    let stale = make_update("Stale original Profile revision");
    let (status, problem) =
        boxed_step(|| realm_profile_post(fixture, candidate, creation_commit, &stale)).await;
    assert_eq!(status, StatusCode::CONFLICT, "Profile CAS: {problem}");
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/failed_precondition"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        after
    );
    let mut repeated_creation = original.event.clone();
    repeated_creation.created_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    repeated_creation.producer_proof = None;
    let mut authored = arkret_wire::AuthoredEvent::finalize_with_digest_suite(
        repeated_creation,
        arkret_canonical::DigestSuite::Sha256,
    )
    .unwrap();
    arkret_signatures::sign_event(
        &mut authored,
        &Ed25519PayloadSigner::new(
            SigningKey::from_bytes(&[33; 32]),
            candidate.initial_resolution.did.clone(),
            candidate.control_method_kid.clone(),
        ),
        arkret_signatures::SignEventOptions::new(),
    )
    .unwrap();
    let repeated_creation = SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::new(authored.into_event()),
    );
    let (status, problem) =
        boxed_step(|| realm_profile_post(fixture, candidate, creation_commit, &repeated_creation))
            .await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "create-once Profile: {problem}"
    );
    assert_eq!(
        problem["type"],
        "https://arkret.org/problems/failed_precondition"
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        after
    );
}

async fn realm_profile_post(
    fixture: &Fixture,
    candidate: &RealmActorCreatePayload,
    creation_commit: &arkret_wire::StreamCommit,
    request: &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody,
) -> (StatusCode, Value) {
    let metadata = RealmActorControlHttpMetadata {
        actor_id: candidate.actor_id.clone(),
        control_ref: arkret_wire::CommittedEventRef {
            event_id: creation_commit.event_ref.clone(),
            commit_id: creation_commit.commit_id.clone(),
            stream_ref: creation_commit.stream_ref.clone(),
            stream_position: creation_commit.stream_position,
        },
    };
    control_post(
        fixture,
        &metadata,
        &candidate.control_method_kid,
        "/_arkret/self/events",
        arkret_wire::ServiceOperationId::SelfEventsCommandSubmitV1,
        &json!(request),
    )
    .await
}

async fn ghost_external_uniqueness(
    fixture: &Fixture,
    package: &AppletPackage,
    grant: &arkret_wire::GrantId,
) {
    use arkret_models_kernel::events_payloads::realm::{GhostExternalRef, RealmGhostCreatePayload};

    let signer = Ed25519PayloadSigner::new(
        applet_service_signing_key(&package.webhook_signature_policy.key_ref),
        applet_service_did(package),
        package.webhook_signature_policy.key_ref.clone(),
    );
    let external = GhostExternalRef {
        protocol: "fixture".into(),
        instance_id: "bridge-native".into(),
        external_user_id: format!("external-{}", uuid::Uuid::now_v7()),
    };
    let create = |name: &str| {
        realm_actor_mls_fixture::signed_event(
            package,
            ActorId::service(package.service_id.clone()),
            ScopeRef::RealmControl {
                realm_id: fixture.realm.clone(),
            },
            EventKind::RealmGhostCreate,
            json!(RealmGhostCreatePayload {
                applet_id: package.applet_id.clone(),
                authorization_ref: grant.clone(),
                external_ref: external.clone(),
                display_name: name.into(),
                avatar_blob_ref: None,
            }),
            Some(grant),
            &signer,
        )
    };
    let send = |event: Event, key: &'static str| async move {
        let (status, value) = fixture
            .service_post(
                package,
                "/_arkret/edge/applets/transactions",
                arkret_wire::ServiceOperationId::EDGE_APPLET_TRANSACTION_COMMAND_SUBMIT_V1,
                &json!(AppletEventTransactionRequestBody {
                    applet_id: package.applet_id.clone(),
                    source_id: package.service_id.clone(),
                    events: vec![event],
                    signals: vec![],
                }),
                key,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "Ghost transaction: {value}");
        serde_json::from_value::<AppletTransactionResponseBody>(value).unwrap()
    };

    let original = create("Accepted external user");
    let accepted = boxed_step(|| send(original.clone(), "ghost-winner")).await;
    assert_eq!(
        accepted.status(),
        AppletTransactionStatus::Accepted,
        "{accepted:?}"
    );
    let [winner] = accepted.committed_event_refs() else {
        panic!("one committed Ghost creation required");
    };
    assert_eq!(winner.event_id, original.event_id);
    assert_eq!(
        winner.stream_ref,
        StreamRef::RealmControl {
            realm_id: fixture.realm.clone()
        }
    );
    let before = boxed_step(|| native_business_footprint(fixture)).await;
    let competing = create("Another mapping of the same user");
    assert_ne!(competing.event_id, original.event_id);
    assert_eq!(
        competing.payload.get("external_ref"),
        original.payload.get("external_ref")
    );
    let refused = boxed_step(|| send(competing.clone(), "occupied-external")).await;
    assert_eq!(
        refused.status(),
        AppletTransactionStatus::Rejected,
        "{refused:?}"
    );
    let [failure] = refused.rejections() else {
        panic!("one rejected external tuple required");
    };
    assert_eq!(failure.event_id.as_ref(), Some(&competing.event_id));
    assert_eq!(json!(failure.reason_code), json!("duplicate_conflict"));
    assert!(
        fixture
            .state
            .test_persistence()
            .authority_commits()
            .committed_event(&competing.event_id)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
    let replay = boxed_step(|| send(original.clone(), "ghost-winner-replay")).await;
    assert_eq!(replay, accepted);
    let stored = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&original.event_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.event, original);
    assert_eq!(stored.commit.commit_id, winner.commit_id);
    assert_eq!(
        boxed_step(|| native_business_footprint(fixture)).await,
        before
    );
}

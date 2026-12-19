//! Real public RFC MLS transitions and native negative capture publications.
use arkret_mls::{ArkretMlsGroup, ArkretMlsIdentity, ArkretMlsSigner};
use arkret_models_crypto::EncryptedAttachmentKeyRef;
use coland_storage::MlsGroupCurrentStore as _;

use super::*;

pub(super) async fn genesis(
    fixture: &Fixture,
    scope: &ScopeRef,
) -> (Box<ArkretMlsGroup>, EncryptedAttachmentKeyRef) {
    let history = &fixture.pcr.history;
    let actor = ActorId::account(history.account.clone());
    let key = SigningKey::from_bytes(&history.founding_device_signing_seed);
    let authorization = history
        .events
        .iter()
        .find(|event| event.kind == EventKind::DeviceAuthorize)
        .unwrap()
        .event_id
        .clone();
    let identity = ArkretMlsIdentity::new_human_device(
        actor.clone(),
        history.founding_device_id.clone(),
        ArkretMlsSigner::from_ed25519_signing_key(key.clone()),
    )
    .unwrap()
    .with_endpoint_auth_bundle(history.founding_endpoint())
    .unwrap();
    let binding =
        arkret_models_crypto::MlsGovernanceBindingPayload::new(scope.clone(), None, 0, 0, 0)
            .unwrap();
    let mut group = Box::new(
        identity
            .create_group_with_governance_binding(scope, &binding)
            .unwrap(),
    );
    let (info, tree) = group.public_group_state_bytes().unwrap();
    let material = arkret_wire::MlsGroupStateMaterial::from_bytes(&info, &tree);
    let info = super::super::realm_actor_mls_fixture::public_material_ref(&info);
    let tree = super::super::realm_actor_mls_fixture::public_material_ref(&tree);
    let event=fixture.admin_event(EventKind::MlsGenesis,scope.clone(),json!({
        "cipher_suite":"MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519","group_info_ref":info,"ratchet_tree_ref":tree,
        "creator_leaf_authority":{"leaf_signature_key_base64url":arkret_canonical::base64url_encode(key.verifying_key().as_bytes()),
            "endpoint":{"kind":"device","device_id":history.founding_device_id},"authorization_event_id":authorization},
        "governance_binding":binding
    }));
    let event = fixture.sign_admin(event);
    let submission = arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
        arkret_wire::EventAdmissionSubmission::with_genesis_material(
            event.clone(),
            material.clone(),
        ),
    );
    let (status, outcome) = realm_native_fixture::boxed_step(|| async {
        fixture
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!(submission),
                None,
            )
            .await
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual capture MLS Genesis: {outcome}"
    );
    assert_accepted_event(fixture, &event).await;
    group
        .install_local_creator_binding(actor, Some(authorization))
        .unwrap();
    let reference =
        serde_json::from_value(json!({"algorithm":"MLS","group_state_ref":event.event_id}))
            .unwrap();
    (group, reference)
}

pub(super) async fn advance(
    fixture: &Fixture,
    scope: &ScopeRef,
    group: &mut ArkretMlsGroup,
) -> EncryptedAttachmentKeyRef {
    let previous = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let binding = arkret_models_crypto::MlsGovernanceBindingPayload::new(
        scope.clone(),
        Some(previous.current_mls_commit_event_ref.clone()),
        previous.epoch,
        previous.epoch + 1,
        previous.current_key_access_revision,
    )
    .unwrap();
    let envelope = group
        .self_update_commit_with_governance_binding(&binding)
        .unwrap();
    let (payload, material) = super::super::realm_actor_mls_fixture::commit_payload(
        group,
        previous.current_mls_commit_event_ref.clone(),
        previous.current_key_access_revision,
        &envelope,
        binding,
    )
    .unwrap();
    let event = fixture.admin_event(EventKind::MlsCommit, scope.clone(), json!(payload));
    let submission =
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::MlsCommit(
            arkret_wire::MlsCommitSubmission {
                mls_group_state_material: Some(material.clone()),
                approval_signatures: None,

                recovery_source: None,
                commit_event: event.clone(),
                welcomes: Vec::new(),
                idempotency_key: arkret_wire::UuidV7::new(uuid::Uuid::now_v7()).unwrap(),
            },
        );
    let (status, outcome) = realm_native_fixture::boxed_step(|| async {
        fixture
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &json!(submission),
                None,
            )
            .await
    })
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "actual capture MLS update: {outcome}"
    );
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(&event.event_id)
        .await
        .unwrap()
        .unwrap();
    let accepted = arkret_wire::CommittedEventFullView {
        event: accepted.event,
        commit: accepted.commit,
    };
    assert_eq!(
        group.install_accepted_commit(&accepted, &previous).unwrap(),
        previous.epoch + 1
    );
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    assert_eq!(current.current_mls_commit_event_ref, event.event_id);
    serde_json::from_value(json!({"algorithm":"MLS","group_state_ref":event.event_id})).unwrap()
}

pub(super) async fn footprint(fixture: &Fixture) -> Value {
    let mut conn = fixture.pool.get().await.unwrap();
    diesel::sql_query("SELECT jsonb_build_object('events',(SELECT COALESCE(jsonb_agg(to_jsonb(e) ORDER BY pk),'[]') FROM canonical_events e WHERE state='committed'),'commits',(SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY commit_id),'[]') FROM stream_commits c),'capture',(SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY call_id,selector::text),'[]') FROM call_component_current_states c),'nonces',(SELECT count(*) FROM call_voluntary_join_nonces),'quota',(SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY to_jsonb(c)::text),'[]') FROM capability_quota_consumptions c)) AS value")
        .get_result::<Current>(&mut *conn).await.unwrap().value
}

pub(super) async fn reject_start(
    fixture: &Fixture,
    start: &Event,
    key: Option<Value>,
    expected_code: arkret_wire::ErrorCode,
    label: &str,
) {
    let mut candidate = start.clone();
    let metadata = candidate
        .payload
        .get_mut("capture_metadata")
        .unwrap()
        .as_object_mut()
        .unwrap();
    match key {
        Some(key) => {
            metadata.insert("key_ref".into(), key);
        }
        None => {
            metadata.remove("key_ref");
        }
    }
    candidate = fixture.sign_admin(candidate);
    let before = footprint(fixture).await;
    let body = json!(
        arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(candidate)
        )
    );
    let (status, outcome) = realm_native_fixture::boxed_step(|| async {
        fixture
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &body,
                None,
            )
            .await
    })
    .await;
    assert!(
        status.is_client_error(),
        "{label} must reject at native Start: {status} {outcome}"
    );
    let problem: arkret_wire::Problem = serde_json::from_value(outcome).unwrap();
    assert_eq!(problem.status, status.as_u16());
    assert_eq!(
        problem.error_code(),
        Some(expected_code),
        "{label} must reach its registered source or schema refusal"
    );
    assert_eq!(
        footprint(fixture).await,
        before,
        "{label} changed accepted Events/Commits/capture/quota"
    );
}

pub(super) async fn before_start(fixture: &Fixture, start: &Event) {
    reject_start(
        fixture,
        start,
        None,
        arkret_wire::ErrorCode::SchemaViolation,
        "recording Start missing Q",
    )
    .await;
    reject_start(
        fixture,
        start,
        Some(Value::Null),
        arkret_wire::ErrorCode::SchemaViolation,
        "recording Start null Q",
    )
    .await;
    let unknown =
        arkret_wire::EventId::from_digest(arkret_canonical::DigestSuite::Sha256, [0x19; 32]);
    reject_start(
        fixture,
        start,
        Some(json!({"algorithm":"MLS","group_state_ref":unknown})),
        arkret_wire::ErrorCode::FailedPrecondition,
        "unaccepted Q",
    )
    .await;
    let scope = ScopeRef::realm(realm_native_fixture::boxed_step(|| fixture.create_realm()).await);
    let (_, foreign_key) = realm_native_fixture::boxed_step(|| genesis(fixture, &scope)).await;
    reject_start(
        fixture,
        start,
        Some(json!(foreign_key)),
        arkret_wire::ErrorCode::FailedPrecondition,
        "another actual scope's accepted Q",
    )
    .await;
}

pub(super) async fn reject_stale_start(
    fixture: &Fixture,
    start: &Event,
    next: &EncryptedAttachmentKeyRef,
) {
    let current = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(&ScopeRef::Call {
        parent_scope: Box::new(start.scope_ref.clone()),
        call_id: serde_json::from_value(start.payload["call_id"].clone()).unwrap(),
    })
    .await
    .unwrap()
    .unwrap()
    .value;
    assert_eq!(
        next.group_state_ref.event_id().unwrap(),
        current.current_mls_commit_event_ref
    );
    // The original segment consumed its one-shot permission. A new, genuinely
    // accepted permission isolates the stale-Q gate from quota exhaustion.
    let actor = ActorId::account(fixture.pcr.history.account.clone());
    let permission=fixture.admin_event(EventKind::CapabilityGrant,start.scope_ref.clone(),json!({"grant":{
        "schema":"ak.schema.capability.v1","realm_id":fixture.realm,"issuer_actor_id":actor,"subject":actor,
        "actions":["ak.call.record"],"resources":[{"kind":"realm","realm_id":fixture.realm}],
        "constraints":[{"constraint_kind":"quota","constraint_subkind":"rate","effect":"allow","max_operation_count":1,"period_ms":3600000,"constraint_scope":"per_actor"}],
        "issuer_authority_refs":[{"kind":"realm_root","realm_id":fixture.realm,"authority_event_id":fixture.authority_event_ref,"authority_generation":"0"}],
        "issued_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())}}));
    let grant = arkret_wire::GrantId::from_event_id(&permission.event_id);
    realm_native_fixture::boxed_step(|| accepted_admin_domain_event(fixture, permission)).await;
    let mut candidate = start.clone();
    candidate.created_at =
        arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    candidate
        .payload
        .insert("recording_id".into(), json!("stale-q-segment"));
    candidate.authorization_ref =
        Some(arkret_wire::AuthorizationRef::new(grant.to_string()).unwrap());
    let key = candidate.payload["capture_metadata"]["key_ref"].clone();
    reject_start(
        fixture,
        &candidate,
        Some(key),
        arkret_wire::ErrorCode::FailedPrecondition,
        "accepted predecessor Q cannot start a new segment",
    )
    .await;
    assert_eq!(consumption_count(&fixture.pool, &grant).await, 0);
}

pub(super) async fn reject_ready(
    fixture: &Fixture,
    package: &AppletPackage,
    body: &Value,
    label: &str,
) {
    let before = footprint(fixture).await;
    let (status, outcome) = realm_native_fixture::boxed_step(|| async {
        fixture
            .service_post(
                package,
                "/_arkret/peer/events",
                arkret_wire::ServiceOperationId::PEER_EVENTS_COMMAND_SUBMIT_V1,
                body,
                label,
            )
            .await
    })
    .await;
    assert!(
        status.is_client_error(),
        "{label} must reject at actual peer HTTP: {status} {outcome}"
    );
    assert_eq!(
        footprint(fixture).await,
        before,
        "{label} changed accepted Events/Commits/capture/quota"
    );
}

pub(super) fn invalid_artifacts(
    artifact: &Value,
    original: &EncryptedAttachmentKeyRef,
    next: &EncryptedAttachmentKeyRef,
) -> Vec<(&'static str, Value)> {
    let mut cases = Vec::new();
    let mut changed = artifact.clone();
    changed["encryption"]["key_ref"] = json!(next);
    cases.push(("ready-cannot-replace-original-Q-with-current-Q", changed));
    let mut changed = artifact.clone();
    changed["encryption"]["key_ref"]["group_state_ref"] =
        json!(original.group_state_ref.event_id().unwrap().event_digest());
    cases.push((
        "ready-cannot-change-Q-spelling-to-equivalent-digest",
        changed,
    ));
    for (field, label) in [
        ("key_ref", "ready-missing-key-ref"),
        ("nonce_prefix", "ready-missing-nonce-prefix"),
        ("segment_bytes", "ready-missing-segment-size"),
    ] {
        let mut changed = artifact.clone();
        changed["encryption"].as_object_mut().unwrap().remove(field);
        cases.push((label, changed));
    }
    let mut changed = artifact.clone();
    changed["encryption"]["nonce_prefix"] = json!(arkret_canonical::base64url_encode([0x53; 18]));
    cases.push(("ready-short-nonce-prefix", changed));
    let mut changed = artifact.clone();
    changed["encryption"]["segment_bytes"] = json!(1023);
    cases.push(("ready-segment-size-below-minimum", changed));
    let mut changed = artifact.clone();
    changed["encryption"]["encryption_algorithm"] = json!("mls_exporter_aead_xchacha20poly1305");
    cases.push(("ready-retired-whole-file-algorithm", changed));
    for (size, label) in [
        (15_u64, "ready-shorter-than-one-tag"),
        (1041, "ready-size-in-stream-geometry-gap"),
        (1040 * 1_048_576 + 1, "ready-more-than-maximum-segments"),
        (
            9_007_199_254_740_991,
            "ready-maximum-signed-size-exceeds-stream-bound",
        ),
    ] {
        let mut changed = artifact.clone();
        changed["size_bytes"] = json!(size);
        cases.push((label, changed));
    }
    cases
}

/// Two distinct device-signed submissions must not both occupy the creator slot.
pub(super) async fn race_join(fixture: &Fixture, join: &Event, issuer: &arkret_wire::DidCoreId) {
    use arkret_models_collaboration::call_invitation::{
        CallMediaJoinContext, CallRefreshJoinContext, CallRefreshJoinKind,
        CallVoluntaryJoinContext, CallVoluntaryJoinKind,
    };
    use arkret_models_collaboration::objects::media::CallMediaTokenExchangeRequestBody;
    use coland_storage::AuthorityCommitStore as _;
    let store = coland_storage_postgres::PgAuthorityCommitStore {
        pool: fixture.pool.clone(),
    };
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let mut request = CallMediaTokenExchangeRequestBody {
        scope_ref: join.scope_ref.clone(),
        call_id: serde_json::from_value(join.payload["call_id"].clone()).unwrap(),
        actor_id: join.actor_id.clone(),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: arkret_wire::DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7()))
                .unwrap(),
        },
        focus_id: "capture-focus".to_string(),
        capability_refs: None,
        desired_media: None,
        join_context: CallMediaJoinContext::Voluntary(CallVoluntaryJoinContext {
            kind: CallVoluntaryJoinKind::Voluntary,
            created_at: now,
            expires_at: now + jiff::SignedDuration::from_secs(60),
            nonce: arkret_canonical::base64url_encode([41; 32]),
            proof: None,
        }),
    };

    let refused = async |req: &CallMediaTokenExchangeRequestBody| {
        let before = footprint(fixture).await;
        let err = store
            .check_call_media_release(req, issuer)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("first-leg creator bootstrap"),
            "unexpected gate: {err}"
        );
        assert_eq!(before, footprint(fixture).await);
    };
    refused(&request).await;
    request.endpoint = arkret_wire::EndpointId::Device {
        device_id: fixture.pcr.history.founding_device_id.clone(),
    };
    let method = &join.producer_proof.as_ref().unwrap().verification_method;
    let key = SigningKey::from_bytes(&fixture.pcr.history.founding_device_signing_seed);
    let mut voluntary = request.clone();
    let CallMediaJoinContext::Voluntary(intent) = &mut voluntary.join_context else {
        unreachable!()
    };
    intent.proof = Some(
        arkret_models_collaboration::call_invitation::CallVoluntaryJoinProof {
            verification_method: method.as_str().to_owned(),
            signature: String::new(),
        },
    );
    arkret_signatures::call_invitation::sign_call_voluntary_join(&mut voluntary, &key).unwrap();
    arkret_signatures::call_invitation::verify_call_voluntary_join(
        &voluntary,
        method,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        },
        now,
    )
    .unwrap();
    assert!(
        store
            .check_call_media_release(&voluntary, issuer)
            .await
            .unwrap()
    );
    let consumed = footprint(fixture).await;
    assert!(
        !store
            .check_call_media_release(&voluntary, issuer)
            .await
            .unwrap()
    );
    assert_eq!(consumed, footprint(fixture).await);
    request.join_context = CallMediaJoinContext::Refresh(CallRefreshJoinContext {
        kind: CallRefreshJoinKind::Refresh,
        participant_id: format!("ak:rtc_participant:{}", uuid::Uuid::now_v7()),
    });
    refused(&request).await;
    let mut other = join.clone();
    other.payload.get_mut("roster_delta").unwrap()["participant"]["media"] =
        json!({"audio_enabled":true,"video_enabled":false,"screen_share_enabled":false});
    let other = fixture.sign_admin(other);
    assert_ne!(join.event_id, other.event_id);
    let submit = async |event: Event| {
        let body = json!(
            arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::Event(
                arkret_wire::EventAdmissionSubmission::new(event)
            )
        );
        fixture
            .admin_post(
                "/_arkret/self/events",
                arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1,
                &body,
                None,
            )
            .await
    };
    let (a, b) = tokio::join!(submit(join.clone()), submit(other));
    let (accepted, denied) = if a.0 == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(
        accepted.0,
        StatusCode::OK,
        "neither join accepted: {} / {}",
        accepted.1,
        denied.1
    );
    assert!(
        denied.0.is_client_error() || denied.0 == StatusCode::SERVICE_UNAVAILABLE,
        "second initial join reached the same call: {}",
        denied.0
    );
    let mut conn = fixture.pool.get().await.unwrap();
    let row=diesel::sql_query("SELECT to_jsonb(count(*)) AS value FROM canonical_events WHERE state='committed' AND kind='ak.call.state' AND envelope#>>'{payload,call_id}'=$1 AND envelope#>>'{payload,roster_delta,operation}'='join'")
        .bind::<Text,_>(join.payload["call_id"].as_str().unwrap()).get_result::<Current>(&mut *conn).await.unwrap();
    assert_eq!(row.value, json!(1));
    drop(conn);
    refused(&voluntary).await;
}

pub(super) async fn sibling_key(fixture: &Fixture, start: &Event) -> EncryptedAttachmentKeyRef {
    let scope = start.scope_ref.clone();
    let create = fixture.admin_event(
        EventKind::CallCreate,
        scope.clone(),
        json!({"initial_state":"ringing"}),
    );
    let call_id = arkret_wire::CallId::from_event_id(&create.event_id);
    assert_ne!(json!(call_id), start.payload["call_id"]);
    realm_native_fixture::boxed_step(|| accepted_admin_domain_event(fixture, create)).await;
    let join = fixture.admin_event(
        EventKind::CallState,
        scope.clone(),
        json!({"call_id":call_id,
        "roster_delta":{"operation":"join","participant":{"actor_id":start.actor_id,
        "endpoint":{"kind":"device","device_id":fixture.pcr.history.founding_device_id}}}}),
    );
    realm_native_fixture::boxed_step(|| accepted_admin_domain_event(fixture, join)).await;
    let sibling = ScopeRef::Call {
        parent_scope: Box::new(scope),
        call_id,
    };
    realm_native_fixture::boxed_step(|| genesis(fixture, &sibling))
        .await
        .1
}

/// Inject a pending access revision in just one axis of this isolated database.
/// Compare the complete business footprint before restoring the original cut.
pub(super) async fn stale_axis(
    fixture: &Fixture,
    scope: &ScopeRef,
    start: &Event,
    key: &EncryptedAttachmentKeyRef,
) {
    let scope_key =
        String::from_utf8(arkret_canonical::canonical_json_bytes(scope).unwrap()).unwrap();
    let mut conn = fixture.pool.get().await.unwrap();
    let original =
        diesel::sql_query("SELECT value FROM mls_group_current_states WHERE scope_key=$1")
            .bind::<Text, _>(&scope_key)
            .get_result::<Current>(&mut *conn)
            .await
            .unwrap()
            .value;
    let mut pending = original.clone();
    let revision = &mut pending["current_key_access_revision"];
    let n = revision
        .as_u64()
        .unwrap_or_else(|| revision.as_str().unwrap().parse().unwrap())
        + 1;
    *revision = if revision.is_string() {
        json!(n.to_string())
    } else {
        json!(n)
    };
    let swap = async |from: &Value, to: &Value| {
        let mut db = fixture.pool.get().await.unwrap();
        let rows = diesel::sql_query(
            "UPDATE mls_group_current_states SET value=$1 WHERE scope_key=$2 AND value=$3",
        )
        .bind::<Jsonb, _>(to)
        .bind::<Text, _>(&scope_key)
        .bind::<Jsonb, _>(from)
        .execute(&mut *db)
        .await
        .unwrap();
        assert_eq!(rows, 1);
    };
    drop(conn);
    swap(&original, &pending).await;
    reject_start(
        fixture,
        start,
        Some(json!(key)),
        arkret_wire::ErrorCode::FailedPrecondition,
        "independent MLS rekey barrier",
    )
    .await;
    swap(&pending, &original).await;
}

/// Read the actual accepted Call tree over the authenticated self route.
/// Exercise forwarding selection and peer-origin checks separately at the store.
pub(super) async fn check_removal_projection(
    fixture: &Fixture,
    scope: &ScopeRef,
    other: &arkret_wire::DidCoreId,
    handoff: Option<&Fixture>,
) {
    use arkret_models_kernel::mls_roster_authority::{
        MlsRemovalTargetsReadRequestBody, MlsRemovalTargetsReadResponseBody,
    };
    use coland_storage::{AuthorityCommitStore as _, MlsRemovalTargetsRead};
    let history = &fixture.pcr.history;
    let group = coland_storage_postgres::PgMlsGroupCurrentStore {
        pool: fixture.pool.clone(),
    }
    .current(scope)
    .await
    .unwrap()
    .unwrap()
    .value;
    let mut request = MlsRemovalTargetsReadRequestBody {
        effective_scope: scope.clone(),
        genesis_event_ref: group.genesis_event_ref,
        current_mls_commit_event_ref: group.current_mls_commit_event_ref,
        caller_actor_id: ActorId::account(history.account.clone()),
        endpoint: arkret_wire::EndpointId::Device {
            device_id: history.founding_device_id.clone(),
        },
        authorization_event_ref: history
            .events
            .iter()
            .find(|e| e.kind == EventKind::DeviceAuthorize)
            .unwrap()
            .event_id
            .clone(),
        recovery_authorization_event_ref: None,
    };
    let read = async |req: &MlsRemovalTargetsReadRequestBody| {
        fixture
            .admin_post(
                "/_arkret/self/mls/removal-targets/resolve",
                arkret_wire::ServiceOperationId::SELF_MLS_REMOVAL_TARGET_READ_RESOLVE_V1,
                &json!(req),
                None,
            )
            .await
    };
    let (status, body) = read(&request).await;
    assert_eq!(status, StatusCode::OK, "removal projection: {body}");
    let response: MlsRemovalTargetsReadResponseBody = serde_json::from_value(body).unwrap();
    response.validate_for_request(&request).unwrap();
    let station = fixture.state.service_core_id();
    assert_eq!(response.governance_station_id, station);
    assert_eq!(response.public_tree_ref, group.public_tree_ref);
    assert_eq!(response.epoch, group.epoch);
    assert_eq!(
        response.current_key_access_revision,
        group.current_key_access_revision
    );
    assert_eq!(
        response.covered_key_access_revision,
        group.covered_key_access_revision
    );
    assert!(response.removal_leaf_indices.is_empty());
    let store = coland_storage_postgres::PgAuthorityCommitStore {
        pool: fixture.pool.clone(),
    };
    assert!(
        matches!(store.read_mls_removal_targets(&request,other,None).await.unwrap(),
        MlsRemovalTargetsRead::ForwardRequired{governance_station_id} if governance_station_id==station)
    );
    assert!(matches!(
        store
            .read_mls_removal_targets(&request, &station, Some(other))
            .await
            .unwrap(),
        MlsRemovalTargetsRead::NotFound
    ));
    if let Some(next) = handoff {
        assert_ne!(next.state.service_core_id(), station);
        realm_native_fixture::boxed_step(|| {
            realm_native_fixture::handoff_runtime_realm(fixture, next)
        })
        .await;
        let destination = next.state.service_core_id();
        let route = store
            .read_mls_removal_targets(&request, &station, None)
            .await
            .unwrap();
        assert!(
            matches!(route,MlsRemovalTargetsRead::ForwardRequired{ref governance_station_id} if governance_station_id==&destination),
            "home did not forward: {route:?}"
        );
        let target = coland_storage_postgres::PgAuthorityCommitStore {
            pool: next.pool.clone(),
        };
        let result = target
            .read_mls_removal_targets(&request, &destination, Some(&station))
            .await
            .unwrap();
        if !matches!(result, MlsRemovalTargetsRead::Authorized(_)) {
            let inventory=diesel::sql_query("SELECT jsonb_build_object('groups',(SELECT count(*) FROM mls_group_current_states),'endpoints',(SELECT count(*) FROM mls_endpoint_current_bindings),'axes',(SELECT count(*) FROM call_component_current_states),'calls',(SELECT count(*) FROM call_state_current_states)) AS value")
                .get_result::<Current>(&mut *next.pool.get().await.unwrap()).await.unwrap().value;
            panic!("new governor rejected projection: {result:?} {inventory}");
        }
        let (status, body) = read(&request).await;
        assert_eq!(
            status,
            StatusCode::OK,
            "forwarded removal projection: {body}"
        );
        let forwarded: MlsRemovalTargetsReadResponseBody = serde_json::from_value(body).unwrap();
        let mut expected = response;
        expected.governance_generation += 1;
        expected.governance_station_id = next.state.service_core_id();
        assert_eq!(json!(forwarded), json!(expected));
    }
    request.endpoint = arkret_wire::EndpointId::Device {
        device_id: arkret_wire::DeviceId::new(format!("ak:device:{}", uuid::Uuid::now_v7()))
            .unwrap(),
    };
    assert_eq!(read(&request).await.0, StatusCode::NOT_FOUND);
}

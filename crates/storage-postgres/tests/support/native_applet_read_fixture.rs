async fn native_applet_reads(
    fixture: &Fixture,
    native: &NativeService,
    candidate: &RealmActorCreatePayload,
    edge: &arkret_bridge_runtime::ArkretEdge,
) {
    if !super::native_read_evidence::recording() {
        return;
    }
    let view = boxed_step(|| query_managed_actor(fixture, native, &candidate.actor_id))
        .await
        .unwrap();
    assert!(view.exists);
    assert_eq!(view.actor_id.as_ref(), Some(&candidate.actor_id));
    let originals = fixture
        .state
        .test_persistence()
        .authority_commits()
        .applet_realm_actor_creations(&fixture.realm, &candidate.applet_id, None)
        .await
        .unwrap();
    let original = originals
        .iter()
        .find(|original| original.event.payload.get("actor_id") == Some(&json!(candidate.actor_id)))
        .unwrap();
    let mut encoded = String::new();
    for byte in arkret_canonical::canonical_json_bytes(&candidate.actor_id).unwrap() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            encoded.push(char::from(byte));
        } else {
            use std::fmt::Write as _;
            write!(&mut encoded, "%{byte:02X}").unwrap();
        }
    }
    let originals = json!({"creation":{"event":original.event,"commit":original.commit},"applet_package":native.package});
    super::native_read_evidence::capture(
        arkret_wire::ServiceOperationId::EdgeAppletActorReadResolveV1,
        "GET",
        &format!("/_arkret/edge/applet/actors/{encoded}"),
        None,
        json!(view),
        originals,
    );
    assert_eq!(
        candidate.actor_role,
        arkret::RealmActorCreatePayloadActorRole::Bot
    );
    let record = PgAppletStore {
        pool: fixture.pool.clone(),
    }
    .get(
        candidate.applet_id.as_str(),
        native.package.service_id.as_str(),
        &coland_storage::applet_effective_scope_key(&candidate.creation_scope).unwrap(),
    )
    .await
    .unwrap()
    .unwrap();
    let grant: Event = serde_json::from_value(
        record["capability_grant_events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["payload"]["grant"]["actions"] == json!(["ak.realm.ghost.create"]))
            .expect("exact Ghost creation grant")
            .clone(),
    )
    .unwrap();
    let authorization_ref = arkret_wire::GrantId::from_event_id(&grant.event_id);
    let identity = arkret_models_collaboration::events_payloads::realm::GhostExternalRef {
        protocol: "fixture".into(),
        instance_id: "bridge-native".into(),
        external_user_id: " U-%+1 ".into(),
    };
    let external = arkret_models_integration::GhostExternalTuple::from(&identity);
    let payload = arkret_models_collaboration::events_payloads::realm::RealmGhostCreatePayload {
        applet_id: candidate.applet_id.clone(),
        authorization_ref: authorization_ref.clone(),
        external_ref: identity,
        display_name: "External visitor".into(),
        avatar_blob_ref: None,
    };
    let intent = edge
        .service_intent::<arkret_wire::event_spec::RealmGhostCreate>(&fixture.realm, payload)
        .unwrap()
        .with_authorization_ref(authorization_ref.into());
    let authored = edge
        .author_and_sign(&fixture.realm, "fixture/bridge-native/visitor", intent)
        .await
        .unwrap();
    edge.submit_event(&authored).await.unwrap();
    let accepted = fixture
        .state
        .test_persistence()
        .authority_commits()
        .committed_event(authored.event_id())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&accepted.event, authored.event());
    let actor = arkret_wire::GhostActorId::new(arkret_wire::RealmGhostId::from_creation(
        fixture.realm.clone(),
        authored.event_id(),
    ));
    // Creation receipts prove identity but do not attest the current status.
    assert_eq!(actor.realm_ghost_id().realm_id, fixture.realm);
    let original: arkret_models_collaboration::events_payloads::realm::RealmGhostCreatePayload =
        serde_json::from_value(json!(accepted.event.payload)).unwrap();
    assert_eq!(
        arkret_models_integration::GhostExternalTuple::from(&original.external_ref),
        external
    );
    let old = format!(
        "{}/_arkret/edge/applet/third-party/users",
        native.package.base_url.trim_end_matches('/')
    );
    let response = native_http_client(std::time::Duration::from_secs(30))
        .get(old)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_FOUND);
}

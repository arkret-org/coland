async fn signed_project_heads(
    g: &Fixture,
    h: &Fixture,
) -> arkret_models_kernel::authority_commit::ProjectHeadFreshness {
    use arkret_models_kernel::authority_commit::{
        ProjectHead, ProjectHeadBranch, ProjectHeadFreshness, ProjectHeadQuery,
    };
    let mut realm_ids = vec![g.realm.clone(), h.realm.clone()];
    realm_ids.sort();
    let query = ProjectHeadQuery {
        branch: ProjectHeadBranch::HeadFreshness,
        request_nonce: arkret_canonical::base64url_encode(rand::random::<[u8; 16]>()),
        realm_ids,
    };
    let raw = super::native_read_evidence::peer_read(
        h,
        g,
        "/_arkret/peer/streams/scan",
        arkret_wire::ServiceOperationId::PeerCommittedEventReadScanV1,
        &json!(query),
    )
    .await;
    let response: ProjectHeadFreshness = serde_json::from_value(raw).unwrap();
    response
        .validate_for_request(
            &query,
            &g.state.service_core_id(),
            &h.state.service_core_id(),
            arkret_canonical::Timestamp::now(),
        )
        .unwrap();
    arkret_signatures::detached_object::verify_detached_object_signature(
        &response.signature,
        &response.unsigned_body(),
        arkret_wire::DetachedSignatureContext::ProjectHeadFreshness,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: g.state.station_verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    assert!(
        response
            .heads
            .iter()
            .any(|item| matches!(item,ProjectHead::Restricted{realm_id,..} if realm_id==&h.realm))
    );
    response
}

pub(super) async fn project_head_recovery(pool: PgPool) {
    let (g, mut governance) = boxed_step(|| network_fixture(pool)).await;
    let database = coland_storage_postgres::test_database::TestDatabase::lease().await;
    let (h, _home) = boxed_step(|| network_fixture(database.pool())).await;

    let scope = ScopeRef::Realm {
        realm_id: g.realm.clone(),
    };
    let admin = ActorId::account(g.pcr.history.account.clone());
    let mut strand = g.admin_event(
        EventKind::StrandCreate,
        scope.clone(),
        json!({"object": {
            "schema":"ak.schema.strand.v1","realm_id":g.realm,
            "tracks":{"discussion":{"primary":true,"profile":"discussion"}},
            "metadata":{"title":"Foreign project"},"state":"active","created_by":admin,
            "created_at":arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now())
        }}),
    );
    strand.payload.get_mut("object").unwrap()["created_at"] = json!(
        arkret_canonical::format_timestamp_canonical(strand.created_at)
    );
    strand = g.sign_admin(strand);
    boxed_step(|| accepted_admin_domain_event(&g, strand)).await;

    boxed_step(|| join_foreign_project(&g, &h)).await;
    let persistence = h.state.test_persistence();
    let store = persistence.authority_commits();
    let actor = ActorId::account(h.pcr.history.account.clone());
    assert_eq!(
        store
            .project_head_destination(&g.realm, &actor)
            .await
            .unwrap(),
        Some(g.state.service_core_id())
    );
    let proof = boxed_step(|| signed_project_heads(&g, &h)).await;
    store
        .observe_project_heads(
            &g.state.service_core_id(),
            &proof,
            std::time::Instant::now() + std::time::Duration::from_secs(57),
        )
        .await
        .unwrap();
    let create = h.admin_event(
        EventKind::RealmCreate,
        ScopeRef::RealmGenesis,
        json!({"object":{"schema":"ak.schema.realm_genesis.v1","purpose":"sidecar","source_realm_id":g.realm,
            "genesis_salt":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","trust_domain":"ak:trust_domain:station.example",
            "security_class":"standard","governance_station_id":h.state.service_core_id(),
            "initial_join_rule":"closed","initial_history_access":"since_join","initial_discoverability":"invite_only",
            "initial_encryption_backup_policy":"ak.encryption_backup.epoch_content_roots.v1","encryption_mode":"plaintext_allowed"}}),
    );
    let id = arkret_wire::RealmId::from_event_id(&create.event_id);
    let at = arkret_canonical::Timestamp::now();
    let discussion = arkret_models_collaboration::sidecar_operations::main_strand(
        id.clone(),
        create.actor_id.clone(),
        at,
    );
    let main = h.sign_admin(
        arkret_wire::test_support::raw_event_for_actor_at(
            EventKind::StrandCreate.as_str(),
            ScopeRef::Realm {
                realm_id: id.clone(),
            },
            create.actor_id.clone(),
            json!({"object":discussion}),
            at,
        )
        .unwrap(),
    );
    let main_id = arkret_wire::StrandId::from_event_id(&main.event_id);
    let (status, response) = h
        .admin_post(
            "/_arkret/self/sidecars/ensure",
            arkret_wire::ServiceOperationId::SELF_SIDECAR_COMMAND_ENSURE_V1,
            &json!({
                "create_event":create,
                "main_strand_event":main,
            }),
            Some(&uuid::Uuid::now_v7().to_string()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");

    use arkret_models_kernel::authority_commit::{ProjectHead, SelfAuthoritySubmitRequestBody};
    let owner = &h.pcr.history.account;
    let project = &g.realm;
    let device = &h.pcr.history.founding_device_id;
    let sign = |unsigned: arkret_models_collaboration::sidecar::SidecarAudienceUnsigned| {
        unsigned
            .into_authenticated_view(&owner.station_id)
            .map_err(coland_storage::PersistenceError::wire_validation)
    };
    let view = store
        .sidecar_views_for_controller(owner, Some(project), device, &sign)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(view.sidecar.id, id);
    assert_eq!(view.main_strand_id, main_id);
    assert_eq!(
        view.access_readiness,
        arkret_models_collaboration::sidecar::SidecarAccessReadiness::Ready
    );
    assert!(view.mls_context.is_none());
    let private = ScopeRef::Realm {
        realm_id: id.clone(),
    };
    let message =
        |body: &str, audience: &arkret_models_collaboration::sidecar::SidecarAudienceState| {
            h.admin_event(
                EventKind::MessageCreate,
                private.clone(),
                json!({
                    "strand_id": main_id, "track_name":"discussion",
                    "participant_authority_digest":audience.participant_authority_digest,
                    "audience_revision":audience.audience_revision.to_string(),
                    "content":{"kind":"ak.content.text","body":body,"format":"plain"}
                }),
            )
        };
    let post = |event: Event| {
        json!(SelfAuthoritySubmitRequestBody::Event(
            arkret_wire::EventAdmissionSubmission::new(event)
        ))
    };
    let event = message("retained at home", &view.audience_state);
    let op = arkret_wire::ServiceOperationId::SELF_EVENTS_COMMAND_SUBMIT_V1;
    let (status, response) = h
        .admin_post("/_arkret/self/events", op, &post(event.clone()), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let held = store
        .sidecar_participant_authority_cut(project, &id, owner)
        .await
        .unwrap()
        .unwrap();
    let started = std::time::Instant::now();
    let last = boxed_step(|| signed_project_heads(&g, &h)).await;
    assert_eq!(proof.heads, last.heads);
    assert_ne!(proof.request_nonce, last.request_nonce);
    let governor = &g.state.service_core_id();
    let home = &h.state.service_core_id();
    // Use the signed lifetime and charge the whole round trip, just like H.
    let deadline = started
        + std::time::Duration::try_from(last.expires_at - arkret_canonical::Timestamp::now())
            .unwrap();
    store
        .observe_project_heads(governor, &last, deadline)
        .await
        .unwrap();
    // Stop G's actual HTTPS listener. Keep both station identities and
    // databases, H's client and the original project head unchanged.
    governance.0.abort();
    let _ = (&mut governance.0).await;
    let origin = g.state.config().public_base_url.trim_end_matches('/');
    let address = origin
        .strip_prefix("https://")
        .unwrap()
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let outage = native_http_client(std::time::Duration::from_secs(3))
        .post(format!("{origin}/_arkret/peer/streams/scan"))
        .send()
        .await
        .unwrap_err();
    assert!(outage.is_connect(), "{outage}");
    tokio::time::sleep_until(deadline.into()).await;
    let frozen = store
        .sidecar_views_for_controller(owner, Some(project), device, &sign)
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(
        frozen.access_readiness,
        arkret_models_collaboration::sidecar::SidecarAccessReadiness::Failed
    );
    let stream = arkret_wire::StreamRef::Realm {
        realm_id: id.clone(),
    };
    let scan = arkret_wire::StreamScanRequestBody {
        stream_ref: stream.clone(),
        direction: arkret_wire::StreamScanDirection::After(None),
        limit: 16,
    };
    let coland_storage::AccountStreamScan::Page(page) = store
        .scan_stream_for_account(&scan, owner, home)
        .await
        .unwrap()
    else {
        panic!("missing retained history")
    };
    assert!(
        matches!(page.committed_events.last(), Some(arkret_wire::CommittedEventView::Full(row)) if row.event.event_id==event.event_id)
    );
    let _restored_governor = {
        use salvo::conn::rustls::{Keycert, RustlsConfig};
        use salvo::conn::{Listener, TcpListener};
        let material = native_tls_material();
        let acceptor = TcpListener::new(address)
            .rustls(RustlsConfig::new(
                Keycert::new().cert(material.chain).key(material.key),
            ))
            .bind()
            .await;
        let state = g.state.clone();
        NetworkStation(tokio::spawn(async move {
            salvo::Server::new(acceptor).serve(service(state)).await;
        }))
    };
    let resumed = boxed_step(|| signed_project_heads(&g, &h)).await;
    assert_eq!(resumed.heads, last.heads);
    assert_ne!(resumed.request_nonce, last.request_nonce);
    store
        .observe_project_heads(
            governor,
            &resumed,
            std::time::Instant::now() + std::time::Duration::from_secs(57),
        )
        .await
        .unwrap();
    let restored = store
        .sidecar_participant_authority_cut(project, &id, owner)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        held.participant_authority_digest,
        restored.participant_authority_digest
    );
    let current = store
        .sidecar_views_for_controller(owner, Some(project), device, &sign)
        .await
        .unwrap()
        .into_iter()
        .find(|view| view.sidecar.id == id)
        .unwrap();
    assert_eq!(
        current.audience_state.participant_authority_digest,
        restored.participant_authority_digest
    );
    let (status, response) = h
        .admin_post(
            "/_arkret/self/events",
            op,
            &post(message("new private work", &current.audience_state)),
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let remove = g.admin_event(
        EventKind::MemberState,
        scope,
        json!({"member_actor_id":actor,"membership":"leave","reason":"end project participation"}),
    );
    let (status, response) = g
        .admin_post("/_arkret/self/events", op, &post(remove), None)
        .await;
    assert_eq!(status, StatusCode::OK, "{response}");
    let restricted = boxed_step(|| signed_project_heads(&g, &h)).await;
    assert!(
        restricted
            .heads
            .iter()
            .all(|head| matches!(head, ProjectHead::Restricted { .. }))
    );
    store
        .observe_project_heads(
            governor,
            &restricted,
            std::time::Instant::now() + std::time::Duration::from_secs(57),
        )
        .await
        .unwrap();
    // H must invalidate its earlier proof immediately on G's signed
    // restriction even before asynchronous departure delivery reaches H.
    {
        use diesel::sql_types::{Bool, Text};
        use diesel_async::RunQueryDsl;
        #[derive(diesel::QueryableByName)]
        struct HeadLease {
            #[diesel(sql_type=Bool)]
            suspended: bool,
        }
        let mut conn = h.pool.get().await.unwrap();
        let lease=diesel::sql_query("SELECT expires_at IS NULL AS suspended FROM project_head_observations WHERE realm_id=$1")
            .bind::<Text,_>(project.as_str()).get_result::<HeadLease>(&mut *conn).await.unwrap();
        assert!(lease.suspended);
    }
    let coland_storage::AccountStreamScan::Page(history) = store
        .scan_stream_for_account(&scan, owner, home)
        .await
        .unwrap()
    else {
        panic!("owner history after leaving")
    };
    assert_eq!(history.committed_events.len(), 4);
}

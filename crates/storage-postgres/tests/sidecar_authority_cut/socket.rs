use super::*;

async fn owned_consumer_ws_connect(http: &OwnedConsumerHttpFixture) -> OwnedWebSocketFixture {
    use salvo::conn::rustls::{Keycert, RustlsConfig};
    use salvo::conn::{Acceptor, Listener, TcpListener};
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    // This fixture starts the original TLS listener without the binary's main.
    // Match its declared process provider before any RustlsConfig is built;
    // retain the real CA/hostname validation and every socket authentication gate.
    static TLS_PROVIDER: std::sync::Once = std::sync::Once::new();
    TLS_PROVIDER.call_once(|| {
        rustls::crypto::ring::default_provider()
            .install_default()
            .expect("original Coland ring TLS provider must be selected exactly once");
    });
    let host = url::Url::parse(&http.base_url)
        .unwrap()
        .host_str()
        .unwrap()
        .to_owned();
    let origin = http.base_url.clone();
    let base = origin.replacen("https://", "wss://", 1) + "/_arkret/ws";
    let directory =
        std::env::temp_dir().join(format!("arkret-owned-ws-tls-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir(&directory).unwrap();
    protect_owned_test_path(&directory, 0o700);
    let directory = OwnedCertificateDirectory(directory);
    let certificate = directory.0.join("certificate.pem");
    let private_key = directory.0.join("private-key.pem");
    let ca_config = directory.0.join("ca.cnf");
    let ca_certificate = directory.0.join("ca.pem");
    let ca_key = directory.0.join("ca-key.pem");
    let request = directory.0.join("server.csr");
    let extensions = directory.0.join("server.ext");
    std::fs::write(&ca_config, "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=Owned socket test CA\n[ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n").unwrap();
    std::fs::write(&extensions, format!("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{host}\n")).unwrap();
    let commands = [
        vec![
            "req".to_owned(),
            "-x509".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-sha256".into(),
            "-days".into(),
            "1".into(),
            "-config".into(),
            ca_config.to_str().unwrap().into(),
            "-keyout".into(),
            ca_key.to_str().unwrap().into(),
            "-out".into(),
            ca_certificate.to_str().unwrap().into(),
        ],
        vec![
            "req".to_owned(),
            "-new".into(),
            "-newkey".into(),
            "rsa:2048".into(),
            "-nodes".into(),
            "-keyout".into(),
            private_key.to_str().unwrap().into(),
            "-out".into(),
            request.to_str().unwrap().into(),
            "-subj".into(),
            format!("/CN={host}"),
        ],
        vec![
            "x509".to_owned(),
            "-req".into(),
            "-in".into(),
            request.to_str().unwrap().into(),
            "-CA".into(),
            ca_certificate.to_str().unwrap().into(),
            "-CAkey".into(),
            ca_key.to_str().unwrap().into(),
            "-CAcreateserial".into(),
            "-out".into(),
            certificate.to_str().unwrap().into(),
            "-days".into(),
            "1".into(),
            "-sha256".into(),
            "-extfile".into(),
            extensions.to_str().unwrap().into(),
        ],
    ];
    for args in commands {
        assert!(
            std::process::Command::new("openssl")
                .args(args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success(),
            "temporary test CA and server certificate creation"
        );
    }
    for path in [
        &certificate,
        &private_key,
        &ca_certificate,
        &ca_key,
        &request,
        &ca_config,
        &extensions,
    ] {
        protect_owned_test_path(path, 0o600);
    }
    let acceptor = TcpListener::new("127.0.0.1:0")
        .rustls(RustlsConfig::new(
            Keycert::new()
                .cert_from_path(&certificate)
                .unwrap()
                .key_from_path(&private_key)
                .unwrap(),
        ))
        .bind()
        .await;
    let address = acceptor.holdings()[0]
        .local_addr
        .clone()
        .into_std()
        .unwrap();
    let server = salvo::Server::new(acceptor);
    let handle = server.handle();
    let service = coland_http::service(http.state.clone());
    let server_task = tokio::spawn(async move {
        server.serve(service).await;
    });
    let server = OwnedTlsServer {
        task: server_task,
        handle,
    };
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls::pki_types::CertificateDer::pem_file_iter(&ca_certificate).unwrap() {
        roots.add(certificate.unwrap()).unwrap();
    }
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut request = base.into_client_request().unwrap();
    request
        .headers_mut()
        .insert("Origin", origin.parse().unwrap());
    request.headers_mut().insert(
        "Sec-WebSocket-Protocol",
        arkret_wire::websocket_binding::WEBSOCKET_SUBPROTOCOL
            .parse()
            .unwrap(),
    );
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(40);
    let (socket, response) = tokio::time::timeout_at(deadline, async {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        tokio_tungstenite::client_async_tls_with_config(
            request,
            stream,
            None,
            Some(tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(
                tls,
            ))),
        )
        .await
        .unwrap()
    })
    .await
    .expect("actual TLS upgrade must finish within the scenario deadline");
    assert_eq!(response.status().as_u16(), 101);
    assert_eq!(
        response.headers().get("Sec-WebSocket-Protocol").unwrap(),
        arkret_wire::websocket_binding::WEBSOCKET_SUBPROTOCOL
    );
    OwnedWebSocketFixture {
        socket: Some(socket),
        server,
        _directory: directory,
        deadline,
        channels: std::collections::BTreeMap::new(),
    }
}

async fn owned_consumer_ws_send(
    ws: &mut OwnedWebSocketFixture,
    frame: arkret_models_collaboration::sync_frames::websocket::WebSocketClientFrame,
) {
    let opened = match &frame {
        arkret_models_collaboration::sync_frames::websocket::WebSocketClientFrame::Open {
            channel_key,
            operation,
            ..
        } => {
            assert!(
                !ws.channels.contains_key(channel_key),
                "actual socket channel cannot be rebound"
            );
            Some((channel_key.clone(), *operation))
        }
        _ => None,
    };
    use futures_util::SinkExt;
    let bytes = arkret_canonical::canonical_json_string(&frame).unwrap();
    tokio::time::timeout_at(
        ws.deadline,
        ws.socket
            .as_mut()
            .unwrap()
            .send(tokio_tungstenite::tungstenite::Message::Text(bytes.into())),
    )
    .await
    .expect("actual socket write must finish within the scenario deadline")
    .unwrap();
    if let Some((channel_key, operation)) = opened {
        assert!(
            ws.channels
                .insert(channel_key, (operation, false))
                .is_none()
        );
    }
}

async fn owned_consumer_ws_read(
    ws: &mut OwnedWebSocketFixture,
) -> arkret_models_collaboration::sync_frames::websocket::WebSocketServerFrame {
    use futures_util::{SinkExt, StreamExt};
    let socket = ws.socket.as_mut().unwrap();
    let frame = tokio::time::timeout_at(ws.deadline, async {
        loop {
            match socket.next().await.expect("actual socket remains open").unwrap() {
                tokio_tungstenite::tungstenite::Message::Text(text) => {
                    let frame = arkret_models_collaboration::sync_frames::websocket::WebSocketFrameIngress::new(262_144, None)
                        .decode_server_frame_for_channels(text.as_bytes(), |channel_key| {
                            ws.channels.get(channel_key).and_then(|(operation, opened)| opened.then_some(*operation))
                        })
                        .unwrap_or_else(|error| panic!("original socket typed channel schema close_code={:?}", error.close_code));
                    frame.validate().unwrap();
                    break frame;
                }
                tokio_tungstenite::tungstenite::Message::Ping(bytes) => {
                    socket.send(tokio_tungstenite::tungstenite::Message::Pong(bytes)).await.unwrap();
                }
                _ => panic!("only registered text frame or transport ping is expected"),
            }
        }
    }).await.expect("actual socket read must finish within the scenario deadline");
    use arkret_models_collaboration::sync_frames::websocket::WebSocketServerFrame;
    match &frame {
        WebSocketServerFrame::Opened { channel_key } => {
            let (_, opened) = ws
                .channels
                .get_mut(channel_key)
                .expect("Opened must acknowledge the actual requested channel");
            assert!(
                !*opened,
                "the request-bound channel may only be opened once"
            );
            *opened = true;
        }
        WebSocketServerFrame::Data { channel_key, .. }
        | WebSocketServerFrame::ChannelControl { channel_key, .. } => {
            assert!(
                ws.channels
                    .get(channel_key)
                    .is_some_and(|(_, opened)| *opened),
                "physical payload requires an actual Opened channel"
            );
        }
        WebSocketServerFrame::Closed { channel_key, .. } => {
            assert!(
                ws.channels.remove(channel_key).is_some(),
                "Closed must bind an actual requested channel"
            );
        }
        WebSocketServerFrame::ChannelError { channel_key, .. } => {
            assert!(
                ws.channels.contains_key(channel_key),
                "ChannelError must bind an actual requested channel"
            );
        }
        _ => {}
    }
    frame
}

// Only closed frame/rail enums and registered error codes may enter a
// failed-stage diagnostic. No channel id, cursor, token or content is rendered.
fn owned_consumer_ws_diagnostic(
    stage: &'static str,
    frame: &arkret_models_collaboration::sync_frames::websocket::WebSocketServerFrame,
) {
    use std::io::Write;

    use arkret_models_collaboration::sync_frames::websocket::*;
    let (kind, rail, code) = match frame {
        WebSocketServerFrame::Data {
            payload: WebSocketDataPayload::Events(_),
            ..
        } => ("data", "events", None),
        WebSocketServerFrame::ChannelControl {
            payload: WebSocketChannelControlPayload::Events(_),
            ..
        } => ("control", "events", None),
        WebSocketServerFrame::ChannelControl {
            payload: WebSocketChannelControlPayload::Account(_),
            ..
        } => ("control", "account", None),
        WebSocketServerFrame::ChannelControl {
            payload: WebSocketChannelControlPayload::Signal(_),
            ..
        } => ("control", "signal", None),
        WebSocketServerFrame::ChannelControl {
            payload: WebSocketChannelControlPayload::Heartbeat(_),
            ..
        } => ("control", "heartbeat", None),
        WebSocketServerFrame::ChannelError { error, .. } => {
            ("channel_error", "none", Some(error.code))
        }
        WebSocketServerFrame::Closed { .. } => ("closed", "none", None),
        _ => ("other_registered_frame", "none", None),
    };
    writeln!(
        std::io::stdout().lock(),
        "owned socket stage={stage} frame={kind} rail={rail} registered_code={code:?}"
    )
    .unwrap();
}

async fn owned_consumer_ws_non_ping(
    ws: &mut OwnedWebSocketFixture,
) -> arkret_models_collaboration::sync_frames::websocket::WebSocketServerFrame {
    use arkret_models_collaboration::sync_frames::websocket::*;
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        loop {
            let frame = owned_consumer_ws_read(ws).await;
            if let WebSocketServerFrame::Ping { ping_nonce, .. } = frame {
                owned_consumer_ws_send(ws, WebSocketClientFrame::Pong { ping_nonce }).await;
            } else {
                return frame;
            }
        }
    })
    .await
    .expect("original socket produced no non-Ping frame within the 40-second stage budget")
}

pub(super) async fn owned_consumer_websocket_scenario(policy_deny: bool) {
    use arkret_models_collaboration::sync_frames::committed_event_subscribe::CommittedEventSubscribeFrameKind as Kind;
    use arkret_models_collaboration::sync_frames::websocket::*;
    let fixture = boxed_owned_consumer_fixture(1).await;
    let http = Box::pin(owned_consumer_http_fixture(&fixture)).await;
    let mut ws = Box::pin(owned_consumer_ws_connect(&http)).await;
    let WebSocketServerFrame::Challenge {
        connection_nonce,
        nonce,
        ..
    } = owned_consumer_ws_non_ping(&mut ws).await
    else {
        panic!("real socket challenge required");
    };
    let base = http.base_url.replacen("https://", "wss://", 1) + "/_arkret/ws";
    let proof = arkret_signatures::websocket_auth::build_websocket_auth_proof(
        &arkret_signatures::websocket_auth::WebSocketAuthProofRequest {
            base_url: &base,
            session_grant: &http.token,
            nonce: &nonce,
            issued_at: arkret_canonical::Timestamp::now(),
            jti: &uuid::Uuid::now_v7().to_string(),
        },
        &http.key,
    )
    .unwrap();
    owned_consumer_ws_send(
        &mut ws,
        WebSocketClientFrame::Authenticate {
            connection_nonce: connection_nonce.clone(),
            session_grant: http.token.clone(),
            dpop_proof: proof.compact_jws,
        },
    )
    .await;
    assert!(
        matches!(owned_consumer_ws_non_ping(&mut ws).await,WebSocketServerFrame::Welcome{limits, authentication_expires_at} if limits.max_channel_count > 0 && limits.max_frame_bytes > 0 && authentication_expires_at > arkret_canonical::Timestamp::now())
    );
    let channel = "owned-current-delivery".to_owned();
    owned_consumer_ws_send(
        &mut ws,
        WebSocketClientFrame::Open {
            channel_key: channel.clone(),
            operation: arkret_wire::WebSocketOperationId::CommittedEventStreamSubscribe,
            parameters: WebSocketOpenParameters::Events(WebSocketEventsOpenParameters {
                stream_refs: Some(vec![fixture.head.commit.stream_ref.clone()]),
                ..Default::default()
            }),
        },
    )
    .await;
    assert!(
        matches!(owned_consumer_ws_non_ping(&mut ws).await,WebSocketServerFrame::Opened{channel_key,..}if channel_key==channel)
    );
    let checkpoint = owned_consumer_ws_non_ping(&mut ws).await;
    owned_consumer_ws_diagnostic("events_checkpoint", &checkpoint);
    assert!(
        matches!(checkpoint,WebSocketServerFrame::ChannelControl{channel_key,payload:WebSocketChannelControlPayload::Events(frame),..}
        if channel_key==channel && frame.kind==Kind::Checkpoint && frame.cursor.is_some())
    );
    let allow = Box::pin(owned_consumer_policy_event(
        &fixture,
        &fixture.head,
        "allow",
        None,
    ))
    .await;
    fixture_commit_step(&fixture.pool, allow.clone())
        .await
        .unwrap();
    ws.deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(40);
    loop {
        assert!(
            tokio::time::Instant::now() < ws.deadline,
            "actual socket delivered accepted full Event"
        );
        match owned_consumer_ws_non_ping(&mut ws).await {
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload: WebSocketChannelControlPayload::Heartbeat(_),
                ..
            } => assert!(channel_key == channel),
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload: WebSocketChannelControlPayload::Events(frame),
                ..
            } if frame.kind == Kind::Heartbeat => {
                assert!(
                    channel_key == channel && frame.cursor.is_none() && frame.payload.is_none()
                );
            }
            WebSocketServerFrame::Data {
                channel_key,
                payload: WebSocketDataPayload::Events(frame),
            } => {
                assert!(channel_key == channel && frame.kind == Kind::CommittedEvent);
                let arkret_wire::CommittedEventView::Full(full) = frame.committed_event().unwrap()
                else {
                    panic!("full Event required");
                };
                assert!(
                    full.event == allow.authority_commit.event
                        && full.commit == allow.authority_commit.commit
                );
                assert!(frame.cursor.is_none());
                break;
            }
            _ => panic!("unexpected original socket delivery rail"),
        }
    }
    // The first HTTP response ends after the delivered Event. The socket
    // worker resumes from its cursor and emits a second checkpoint at the
    // idle head. Complete that handoff before revoking permission so no
    // pre-revocation checkpoint is mistaken for the terminal control.
    for stage in ["after_delivery", "resumed_idle_head"] {
        let checkpoint = owned_consumer_ws_non_ping(&mut ws).await;
        owned_consumer_ws_diagnostic(stage, &checkpoint);
        assert!(
            matches!(checkpoint, WebSocketServerFrame::ChannelControl {
                channel_key,
                payload: WebSocketChannelControlPayload::Events(frame), ..
            } if channel_key == channel && frame.kind == Kind::Checkpoint
                && frame.payload.is_none()
                && frame.cursor.as_ref().is_some_and(|cursor| !cursor.is_empty())),
            "expected a payload-free checkpoint at {stage}"
        );
    }
    let changed = if policy_deny {
        Box::pin(owned_consumer_policy_event(
            &fixture,
            &allow.authority_commit,
            "deny",
            Some(&allow.authority_commit),
        ))
        .await
    } else {
        Box::pin(ordinary_realm::source_request(&fixture.pool,ordinary_realm::next_request_for_actor(&allow.authority_commit,
            EventKind::MemberState,arkret_wire::ActorId::account(fixture.controller.history.account.clone()),
            serde_json::json!({"member_actor_id":arkret_wire::ActorId::account(fixture.controller.history.account.clone()),"membership":"leave"}),
            allow.authority_commit.commit.committed_at+jiff::SignedDuration::from_millis(1)))).await
    };
    fixture_commit_step(&fixture.pool, changed).await.unwrap();
    let before = owned_consumer_footprint(
        &fixture.pool,
        &fixture
            .head
            .event
            .require_realm_id()
            .expect("Realm fixture"),
    )
    .await;
    ws.deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(40);
    let mut terminal = false;
    loop {
        assert!(
            tokio::time::Instant::now() < ws.deadline,
            "current change must terminate original socket channel"
        );
        match owned_consumer_ws_non_ping(&mut ws).await {
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload: WebSocketChannelControlPayload::Heartbeat(_),
                ..
            } => assert!(channel_key == channel),
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload: WebSocketChannelControlPayload::Events(frame),
                ..
            } if frame.kind == Kind::Heartbeat => {
                assert!(
                    channel_key == channel && frame.cursor.is_none() && frame.payload.is_none()
                );
            }
            WebSocketServerFrame::ChannelControl {
                channel_key,
                payload: WebSocketChannelControlPayload::Events(frame),
                ..
            } => {
                assert!(
                    channel_key == channel
                        && matches!(frame.kind, Kind::Unauthorized | Kind::ResyncRequired)
                );
                assert!(frame.payload.is_none() && frame.cursor.is_none());
                terminal = true;
            }
            WebSocketServerFrame::Closed {
                channel_key,
                reason,
            } => {
                assert!(
                    channel_key == channel
                        && terminal
                        && reason == WebSocketClosedReason::Completed
                );
                break;
            }
            WebSocketServerFrame::Data { .. } => {
                panic!("current refusal forbids physical socket Data")
            }
            _ => panic!("only original payload-free terminal rail is allowed"),
        }
    }
    assert!(
        before
            == owned_consumer_footprint(
                &fixture.pool,
                &fixture
                    .head
                    .event
                    .require_realm_id()
                    .expect("Realm fixture")
            )
            .await
    );
    use futures_util::{SinkExt, StreamExt};
    let mut socket = ws.socket.take().unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(40), async {
        socket
            .send(tokio_tungstenite::tungstenite::Message::Close(None))
            .await
            .unwrap();
        loop {
            match socket.next().await {
                Some(Ok(tokio_tungstenite::tungstenite::Message::Close(_))) | None => break,
                Some(Err(tokio_tungstenite::tungstenite::Error::ConnectionClosed)) => break,
                Some(Ok(_)) => {}
                Some(Err(_)) => panic!("original TLS socket close handshake"),
            }
        }
    })
    .await
    .expect("actual socket close must finish within the scenario deadline");
    drop(socket);
    ws.server
        .handle
        .stop_graceful(Some(std::time::Duration::from_secs(5)));
    tokio::time::timeout(std::time::Duration::from_secs(6), &mut ws.server.task)
        .await
        .expect("owned TLS server must stop after socket close")
        .unwrap();
}

// A real native Owned recipient and exact accepted content are locally
// deliverable, but another serving Station has no registered remote governing
// barrier. Separately, a real foreign Station AppState and standard HTTP router
// reject this original Account through the subject/audience binding; its issuer
// response never substitutes a foreign Account for the accepted local one.
// Neither layer claims a remote authenticated content-barrier positive, normal
// OAuth issuance, or coverage of unregistered remote entry points.
pub(super) async fn owned_consumer_remote_barrier_scenario() {
    let fixture = boxed_owned_consumer_fixture(1).await;
    let agent = &fixture.agents[0];
    let evidence = agent
        ._vault
        .state
        .qualified_agent_scope_evidence(&agent.endpoint)
        .await
        .unwrap();
    let scope =
        arkret_models_collaboration::events_payloads::agent::AgentKeyAuthorizePayload::try_from(
            evidence.authorization_event(),
        )
        .unwrap()
        .agent_key_scope;
    let details=serde_json::from_value(serde_json::json!({"controller_principal_id":fixture.controller.history.account.principal_id,
        "agent_key_authorization_event_id":agent.endpoint.authorization_ref.event_id,
        "realm_ids":[fixture.head.event.require_realm_id().expect("Realm fixture")],"strand_ids":[],
        "resources":{"realm_ids":[fixture.head.event.require_realm_id().expect("Realm fixture")],"strand_ids":[]},
        "constraints":{"allowed_tracks":[],"allowed_data_labels":[],"allowed_endpoints":[]},
        "capability_grant_ids":[],"policy_refs":[]})).unwrap();
    let input = coland_storage::AccountContentDeliveryInput {
        realms: vec![
            fixture
                .head
                .event
                .require_realm_id()
                .expect("Realm fixture")
                .clone(),
        ],
        committed_events: vec![arkret_wire::CommittedEventView::Full(
            arkret_wire::CommittedEventFullView {
                event: fixture.head.event.clone(),
                commit: fixture.head.commit.clone(),
            },
        )],
        agent_session_scope: Some((scope.actions.clone(), details)),
        agent_endpoint: Some(agent.endpoint.clone()),
        qualified_agent_scope_evidence: Some(evidence),
        credential_expires_at: Some(
            arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
        ),
        ..Default::default()
    };
    let before = owned_consumer_footprint(
        &fixture.pool,
        &fixture
            .head
            .event
            .require_realm_id()
            .expect("Realm fixture"),
    )
    .await;
    let local = fixture_delivery_step(&fixture.pool, &agent.account, &fixture.station.core, &input)
        .await
        .unwrap()
        .unwrap();
    assert!(local.permits_handoff());
    local.finish().await.unwrap();
    let foreign: arkret_wire::DidCoreId = "ak:did_core:web:remote-serving.example".parse().unwrap();
    let error = fixture_delivery_step(&fixture.pool, &agent.account, &foreign, &input)
        .await
        .err()
        .expect("foreign receiver cannot invent current governing barrier");
    assert!(
        matches!(error,coland_storage::PersistenceError::Conflict(ref message)
        if message=="revision_unavailable: no authenticated current governing delivery barrier"),
        "exact original registered unavailable boundary required"
    );
    assert!(
        before
            == owned_consumer_footprint(
                &fixture.pool,
                &fixture
                    .head
                    .event
                    .require_realm_id()
                    .expect("Realm fixture")
            )
            .await
    );

    let http = Box::new(Box::pin(owned_consumer_http_fixture(&fixture)).await);
    let receiver = historical_control_source::HistoricalControlStation::new(
        "owned-consumer-remote-receiver",
        [0x74; 32],
    );
    let remote = Box::new(
        Box::pin(owned_consumer_http_for_endpoint_with_storage(
            ConsumerEndpointFixture {
                pool: &fixture.pool,
                station: &fixture.station,
                controller: &fixture.controller.history.account,
                realm: &fixture
                    .head
                    .event
                    .require_realm_id()
                    .expect("Realm fixture"),
                agent: &agent.account,
                endpoint: &agent.endpoint,
                vault: &agent._vault,
            },
            None,
            jiff::SignedDuration::from_hours(1),
            Some(&receiver),
        ))
        .await,
    );
    let receiver_pool = remote
        ._receiver_database
        .as_ref()
        .expect("foreign Station holds an independent migrated database lease")
        .pool();
    let receiver_store = PgAuthorityCommitStore {
        pool: receiver_pool.clone(),
    };
    assert!(
        receiver_store
            .committed_event(&fixture.head.event.event_id)
            .await
            .unwrap()
            .is_none()
    );
    let before_receiver = owned_consumer_footprint(
        &receiver_pool,
        &fixture
            .head
            .event
            .require_realm_id()
            .expect("Realm fixture"),
    )
    .await;
    assert!(
        before_receiver["current"]["events"]
            .as_array()
            .unwrap()
            .is_empty()
            && before_receiver["current"]["commits"]
                .as_array()
                .unwrap()
                .is_empty()
            && before_receiver["current"]["authority"].is_null()
    );
    assert!(http.state.service_core_id() == fixture.station.core);
    assert!(http.state.config().trust_domain == remote.state.config().trust_domain);
    assert!(http.key.verifying_key() == remote.key.verifying_key());
    assert!(http.delivery_session_scope == remote.delivery_session_scope);
    assert!(
        http.grant_expires_at > arkret_canonical::Timestamp::now()
            && remote.grant_expires_at > arkret_canonical::Timestamp::now()
    );
    assert!(remote.base_url == remote.state.config().public_base_url.trim_end_matches('/'));
    assert!(
        remote.state.service_core_id() == receiver.core
            && receiver.core != agent.account.station_id
    );
    let path = format!(
        "/_arkret/self/committed-events/{}",
        fixture.head.event.event_id
    );
    let before_http = owned_consumer_footprint(
        &fixture.pool,
        &fixture
            .head
            .event
            .require_realm_id()
            .expect("Realm fixture"),
    )
    .await;
    let mut local_response = Box::pin(owned_consumer_http_get_at_receiver(
        &http,
        &path,
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        true,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut local_response,
        salvo::http::StatusCode::OK,
        "original_account_local_route_exact_content",
    )
    .await;
    let local_view =
        owned_consumer_take_response_json::<arkret_wire::CommittedEventView>(&mut local_response)
            .await
            .unwrap();
    let arkret_wire::CommittedEventView::Full(local_full) = local_view else {
        panic!("local premise requires the complete original accepted Event and Commit");
    };
    assert!(local_full.event == fixture.head.event && local_full.commit == fixture.head.commit);
    assert!(
        before_http
            == owned_consumer_footprint(
                &fixture.pool,
                &fixture
                    .head
                    .event
                    .require_realm_id()
                    .expect("Realm fixture")
            )
            .await
    );
    let mut remote_response = Box::pin(owned_consumer_http_get_at_receiver(
        &remote,
        &path,
        arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
        true,
    ))
    .await;
    owned_consumer_assert_http_status(
        &mut remote_response,
        salvo::http::StatusCode::UNAUTHORIZED,
        "original_account_foreign_receiver_closed_subject_audience",
    )
    .await;
    let bytes = owned_consumer_take_response_bytes(&mut remote_response)
        .await
        .unwrap();
    let problem: arkret_wire::Problem = serde_json::from_slice(&bytes).unwrap();
    assert!(problem.error_code() == Some(arkret_wire::ErrorCode::Unauthenticated));
    assert!(serde_json::from_slice::<arkret_wire::CommittedEventView>(&bytes).is_err());
    let closed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        closed.get("cursor").is_none()
            && closed.get("payload").is_none()
            && closed.get("event").is_none()
            && closed.get("commit").is_none()
    );
    for private_record in [
        arkret_canonical::canonical_json_bytes(&fixture.head.event).unwrap(),
        arkret_canonical::canonical_json_bytes(&fixture.head.commit).unwrap(),
        arkret_canonical::canonical_json_bytes(
            input
                .qualified_agent_scope_evidence
                .as_ref()
                .unwrap()
                .authorization_event(),
        )
        .unwrap(),
    ] {
        assert!(
            !bytes
                .windows(private_record.len())
                .any(|window| window == private_record.as_slice())
        );
    }
    assert!(
        before_http
            == owned_consumer_footprint(
                &fixture.pool,
                &fixture
                    .head
                    .event
                    .require_realm_id()
                    .expect("Realm fixture")
            )
            .await
    );
    assert!(
        before_receiver
            == owned_consumer_footprint(
                &receiver_pool,
                &fixture
                    .head
                    .event
                    .require_realm_id()
                    .expect("Realm fixture")
            )
            .await
    );
}

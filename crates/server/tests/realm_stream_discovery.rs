//! Real HTTP Realm and personal stream discovery, cursor binding and snapshot isolation.

use arkret_wire::{ActorId, EventKind, RealmId, RealmStreamPage, StreamRef};
use coland_http::config::AppConfig;
use coland_http::service;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use coland_test_support::AppStateTestExt as _;
use salvo::http::StatusCode;
use salvo::test::{ResponseExt, TestClient};
use serde_json::{Value, json};

async fn session(
    state: &coland_http::state::AppState,
    account: &arkret_wire::AccountId,
    label: &str,
) -> String {
    let now = arkret_canonical::Timestamp::now();
    let persistence = state.test_persistence();
    let account_pk = persistence
        .accounts()
        .put(&coland_storage::AccountRecord {
            pk: coland_storage::AccountPk(0),
            principal_id: account.principal_id.clone(),
            station_id: account.station_id.clone(),
            localpart: label.to_owned(),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: now,
        })
        .await
        .unwrap();
    let identity = arkret_canonical::canonical_json_bytes(&(&state.service_did(), label)).unwrap();
    let device_id = format!(
        "ak:device:01904100-0000-7000-8000-{}",
        arkret_canonical::sha256_bytes(identity)[..6]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let token = uuid::Uuid::now_v7().to_string();
    persistence
        .sessions()
        .put(&coland_storage::SessionRecord {
            token_hash: format!(
                "sha256:{}",
                arkret_wire::base64url::base64url_encode(arkret_canonical::sha256_bytes(
                    format!("{}:{token}", state.service_id()).as_bytes()
                ))
            ),
            account_pk,
            actor: account.principal_id.to_string(),
            device_id,
            audience: state.service_id().clone(),
            session_public_key: None,
            agent_session: None,
            expires_at: now + jiff::SignedDuration::from_hours(1),
            created_at: now,
            revoked_at: None,
        })
        .await
        .unwrap();
    token
}

async fn listing(
    state: &coland_http::state::AppState,
    token: &str,
    realm: &RealmId,
    limit: usize,
    cursor: Option<&str>,
) -> (StatusCode, Value) {
    let mut url = url::Url::parse(&format!(
        "http://server/_arkret/self/realms/{realm}/streams"
    ))
    .unwrap();
    url.query_pairs_mut()
        .append_pair("limit", &limit.to_string());
    if let Some(cursor) = cursor {
        url.query_pairs_mut().append_pair("cursor", cursor);
    }
    let mut response = TestClient::get(url.as_str())
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&service(state.clone()))
        .await;
    (
        response.status_code.unwrap(),
        response.take_json().await.unwrap(),
    )
}

async fn snapshot(
    state: &coland_http::state::AppState,
    token: &str,
    realm: &RealmId,
    id: Option<&arkret_wire::RealmSnapshotId>,
) -> (StatusCode, Value) {
    let base = "http://server/_arkret/self/realm-state-snapshots";
    let mut response = match id {
        Some(id) => TestClient::get(format!("{base}/{id}")),
        None => TestClient::post(format!("{base}/head/resolve"))
            .json(&serde_json::json!({"stream_ref":{"kind":"realm","realm_id":realm}})),
    }
    .add_header("authorization", format!("Bearer {token}"), true)
    .send(&service(state.clone()))
    .await;
    (
        response.status_code.unwrap(),
        response.take_json().await.unwrap(),
    )
}

fn checked_first(value: serde_json::Value) -> arkret_wire::RealmStateSnapshot {
    let first: arkret_wire::SnapshotFirst = serde_json::from_value(value).unwrap();
    first.start().unwrap().finish().unwrap()
}

fn verify_snapshot(
    state: &coland_http::state::AppState,
    snapshot: &arkret_wire::RealmStateSnapshot,
) {
    let identity = coland_test_support::fixture_service_identity(state.config());
    let key = ed25519_dalek::SigningKey::from_bytes(&coland_test_support::fixture_signing_seed(
        state.config(),
        &identity,
    ));
    let unsigned = arkret_canonical::unsigned_value(snapshot, &["signature"]).unwrap();
    arkret_signatures::detached_object::verify_detached_object_signature(
        &snapshot.signature,
        &unsigned,
        arkret_wire::DetachedSignatureContext::RealmSnapshot,
        &arkret_signatures::PublicKeyMaterial::Ed25519Raw {
            bytes: key.verifying_key().to_bytes().to_vec(),
        },
    )
    .unwrap();
    let identity =
        arkret_canonical::unsigned_value(snapshot, &["signature", "snapshot_id"]).unwrap();
    assert_eq!(
        snapshot.snapshot_id,
        arkret_wire::RealmSnapshotId::from_digest(arkret_canonical::sha256_bytes(
            arkret_canonical::canonical_json_bytes(&identity).unwrap()
        ))
    );
    assert_eq!(snapshot.governance_generation, 0);
    for row in &snapshot.current_state_entries {
        let arkret_wire::CurrentState::Value { revision, .. } = row;
        let head = &snapshot.visible_stream_heads[0];
        assert!(revision.stream_position <= head.stream_position);
        if revision.stream_position == head.stream_position {
            assert_eq!(revision.commit_id, head.commit_id);
        }
    }
}

async fn source_project(
    state: &coland_http::state::AppState,
    pool: &coland_storage_postgres::PgPool,
    account: &arkret_wire::AccountId,
) -> ordinary_realm::Discussion {
    let unit = ordinary_realm::bootstrap_unit_for_account(
        &uuid::Uuid::now_v7().to_string(),
        account,
        &state.service_did(),
    );
    ordinary_realm::open_discussion_unit(pool, unit).await
}

async fn open_personal_stream(
    state: &coland_http::state::AppState,
    pool: &coland_storage_postgres::PgPool,
    project: &ordinary_realm::Discussion,
    controller: &arkret_wire::AccountId,
) -> coland_storage::EventCommitRequest {
    let create =
        ordinary_realm::private_create(pool, &project.head.authority_commit, controller).await;
    let mut create = ordinary_realm::source_pcr_request(pool, create).await;
    seal_commit(state, &mut create.authority_commit.commit);
    let genesis = &create.authority_commit.event.event_id;
    let id = arkret_wire::RealmId::from_event_id(genesis);
    let group = Box::pin(ordinary_realm::ensure_private(
        pool,
        &create,
        &project.strand_id,
    ))
    .await;
    let attach = ordinary_realm::attach_request(
        &group,
        &id,
        json!({"kind":"strand","strand_id":project.strand_id}),
        1,
        None,
        genesis,
    );
    let mut attach = ordinary_realm::source_pcr_request(pool, attach).await;
    seal_commit(state, &mut attach.authority_commit.commit);
    Box::pin(ordinary_realm::submit_private(pool, &attach))
        .await
        .unwrap();
    attach
}

fn seal_commit(state: &coland_http::state::AppState, commit: &mut arkret_wire::StreamCommit) {
    let identity = coland_test_support::fixture_service_identity(state.config());
    let key = ed25519_dalek::SigningKey::from_bytes(&coland_test_support::fixture_signing_seed(
        state.config(),
        &identity,
    ));
    commit.signature = arkret_signatures::detached_object::sign_detached_object(
        &arkret_canonical::canonical::unsigned_value(commit, &["signature"]).unwrap(),
        arkret_wire::DetachedSignatureContext::StreamCommit,
        arkret_wire::DidUrl::new(format!("{}#station-signing", state.service_did())).unwrap(),
        commit.committed_at,
        &key,
    )
    .unwrap();
    commit.validate_content_address().unwrap();
}

fn run_http_scenario<F: std::future::Future<Output = ()> + 'static>(make: fn() -> F) {
    // Salvo's full service plus native admission creates large debug futures.
    std::thread::Builder::new()
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(Box::pin(make()));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn ordinary_chats_share_one_http_stream_and_snapshot_head() {
    run_http_scenario(frozen_enumeration_scenario);
}

async fn frozen_enumeration_scenario() {
    let config = AppConfig {
        development_mode: true,
        ..coland_test_support::app_config()
    };
    let (state, pool) = coland_test_support::app_state_with_pool(config);
    let human = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        state.service_did(),
        "discovery-founder",
    )
    .await;
    let project = source_project(&state, &pool, &human).await;
    let realm = project.realm_id();
    let actor = ActorId::account(human.clone());
    let token = session(&state, &human, "discovery-founder").await;
    let mut head = project.head.authority_commit.clone();
    for index in 0..65 {
        let at = head.commit.committed_at + jiff::SignedDuration::from_millis(1);
        let payload = json!({"object":{"schema":"ak.schema.strand.v1","realm_id":realm,
          "tracks":{"discussion":{"primary":true,"profile":"discussion"}},"metadata":{"title":format!("Chat {index}")},
          "state":"active","created_by":actor,"created_at":arkret_canonical::format_timestamp_canonical(at)}});
        head = admit(
            &state,
            &pool,
            ordinary_realm::next_request_for_actor(
                &head,
                EventKind::StrandCreate,
                actor.clone(),
                payload,
                at,
            ),
        )
        .await
        .authority_commit;
    }
    for limit in [1, 500] {
        let (status, value) = listing(&state, &token, &realm, limit, None).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let page: RealmStreamPage = serde_json::from_value(value).unwrap();
        page.validate(&realm).unwrap();
        assert_eq!(page.streams.len(), 1);
        assert_eq!(page.streams[0].stream_ref(&realm), head.commit.stream_ref);
        assert_eq!(page.streams[0].head_commit_ref, head.commit.commit_id);
        assert!(!page.has_more);
        assert!(page.next_cursor.is_none());
    }
    let (_, value) = snapshot(&state, &token, &realm, None).await;
    let signed: arkret_wire::RealmStateSnapshot = checked_first(value);
    verify_snapshot(&state, &signed);
    assert_eq!(signed.visible_stream_heads.len(), 1);
    assert_eq!(
        signed.visible_stream_heads[0].commit_id,
        head.commit.commit_id
    );
    assert_eq!(
        listing(&state, &token, &realm, 501, None).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
}

#[test]
fn stream_enumeration_new_handles_bind_the_actual_issuing_session() {
    run_http_scenario(issuing_session_scenario);
}

async fn issuing_session_scenario() {
    use diesel_async::RunQueryDsl as _;
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        value: i64,
    }
    let (state, pool) = coland_test_support::app_state_with_pool(AppConfig {
        development_mode: true,
        ..coland_test_support::app_config()
    });
    let human = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        state.service_did(),
        "issuing-session-founder",
    )
    .await;
    // The three independent project bootstraps use the same fixture time.
    // Establish their source contexts before advancing the controller's PCR.
    let mut projects = Vec::new();
    for _ in 0..3 {
        projects.push(source_project(&state, &pool, &human).await);
    }
    let mut streams = Vec::new();
    for project in &projects {
        streams.push(open_personal_stream(&state, &pool, project, &human).await);
    }
    let realm = streams[0]
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let original = session(&state, &human, "issuing-session-founder").await;
    let refreshed = session(&state, &human, "issuing-session-founder").await;
    let (status, first) = listing(&state, &original, &realm, 1, None).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let first: RealmStreamPage = serde_json::from_value(first).unwrap();
    let root = first.next_cursor.unwrap();
    let (status, second) = listing(&state, &refreshed, &realm, 1, Some(&root)).await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let second: RealmStreamPage = serde_json::from_value(second).unwrap();
    let child = second.next_cursor.unwrap();
    // Cursor revocation belongs to the issuing authority. The old HTTP command is retired.
    let response = TestClient::post("http://server/_arkret/self/account/cursor/revoke")
        .add_header("authorization", format!("Bearer {refreshed}"), true)
        .raw_json("{}".to_owned())
        .send(&service(state.clone()))
        .await;
    assert_eq!(response.status_code.unwrap(), StatusCode::NOT_FOUND);
    let now = arkret_canonical::normalize_timestamp_canonical(arkret_canonical::Timestamp::now());
    let identity =
        arkret_canonical::canonical_json_bytes(&(&state.service_did(), "issuing-session-founder"))
            .unwrap();
    let device_id = arkret_wire::DeviceId::new(format!(
        "ak:device:01904100-0000-7000-8000-{}",
        arkret_canonical::sha256_bytes(identity)[..6]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
    .unwrap();
    let token_hash = format!(
        "sha256:{}",
        arkret_canonical::base64url_encode(arkret_canonical::sha256_bytes(
            format!("{}:{refreshed}", state.service_id()).as_bytes()
        ))
    );
    state
        .test_persistence()
        .sync_cursors()
        .record_revocation(&coland_storage::CursorRevocation {
            cursor_digest: arkret_canonical::sha256_hex(
                arkret_server::cursor::Cursor::decode(&child)
                    .unwrap()
                    .h
                    .as_bytes(),
            ),
            account_id: human.clone(),
            device_id: Some(device_id.to_string()),
            session_chain_handle: Some(token_hash),
            scope: "same_session".into(),
            reason_code: "compromised".into(),
            revoked_at: now,
            expires_at: now + jiff::SignedDuration::from_hours((7) * 24),
        })
        .await
        .unwrap();
    let (_, refusal) = listing(&state, &refreshed, &realm, 1, Some(&child)).await;
    assert_eq!(
        refusal["type"],
        "https://arkret.org/problems/cursor_revoked"
    );
    let mut conn = pool.get().await.unwrap();
    let count = diesel::sql_query("SELECT COUNT(*) AS value FROM sync_cursor_handles")
        .get_result::<Count>(&mut *conn)
        .await
        .unwrap()
        .value;
    let (_, refusal) = listing(&state, &refreshed, &realm, 1, None).await;
    assert_eq!(
        refusal["type"],
        "https://arkret.org/problems/cursor_revoked"
    );
    assert_eq!(
        diesel::sql_query("SELECT COUNT(*) AS value FROM sync_cursor_handles")
            .get_result::<Count>(&mut *conn)
            .await
            .unwrap()
            .value,
        count
    );
    let (status, value) = listing(&state, &original, &realm, 1, Some(&root)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
}

async fn admit(
    state: &coland_http::state::AppState,
    pool: &coland_storage_postgres::PgPool,
    mut request: coland_storage::EventCommitRequest,
) -> coland_storage::EventCommitRequest {
    request.authority_commit.commit.signature = ordinary_realm::signature_for_did(
        &state.service_did(),
        request.authority_commit.commit.committed_at,
    );
    let mut request = ordinary_realm::source_request(pool, request).await;
    seal_commit(state, &mut request.authority_commit.commit);
    state
        .test_persistence()
        .commit_event(request.clone())
        .await
        .unwrap();
    request
}

#[test]
fn snapshot_http_retention_preserves_state_and_rejects_oversized_cut_atomically() {
    run_http_scenario(snapshot_retention_http_scenario);
}

async fn snapshot_retention_http_scenario() {
    use diesel_async::RunQueryDsl;
    let (state, pool) = coland_test_support::app_state_with_pool(AppConfig {
        development_mode: true,
        ..coland_test_support::app_config()
    });
    let account = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        state.service_did(),
        "snapshot-retention-http",
    )
    .await;
    let unit = ordinary_realm::bootstrap_unit_for_account(
        &uuid::Uuid::now_v7().to_string(),
        &account,
        &state.service_did(),
    );
    let mut unit = ordinary_realm::source_bootstrap(&pool, unit).await;
    for transaction in &mut unit.transactions {
        seal_commit(&state, &mut transaction.commit);
    }
    state
        .test_persistence()
        .authority_commits()
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = unit.transactions.last().unwrap();
    let realm = parent.event.require_realm_id().expect("Realm fixture");
    let at = parent.commit.committed_at;
    let actor = ActorId::account(account.clone());
    let token = session(&state, &account, "snapshot-retention-http").await;
    let strand = admit(&state, &pool, ordinary_realm::next_request_for_actor(parent,
        EventKind::StrandCreate, actor.clone(), json!({"object":{"schema":"ak.schema.strand.v1","realm_id":realm,
        "tracks":{"discussion":{"primary":true,"profile":"discussion"}},"metadata":{"title":"Retention source"},"state":"active","created_by":actor,"created_at":arkret_canonical::format_timestamp_canonical(at)}}), at)).await;
    let strand_id = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let (status, safe) = snapshot(&state, &token, &realm, None).await;
    assert_eq!(status, StatusCode::OK, "{safe}");
    let safe: arkret_wire::RealmStateSnapshot = checked_first(safe);
    let message = admit(&state, &pool, ordinary_realm::next_request_for_actor(
        &strand.authority_commit, EventKind::MessageCreate, actor.clone(),
        json!({"strand_id":strand_id,"track_name":"discussion","content":{"kind":"ak.content.text","body":"expired HTTP content","format":"plain"}}), at)).await;
    let (status, pre_expiry) = snapshot(&state, &token, &realm, None).await;
    assert_eq!(status, StatusCode::OK, "{pre_expiry}");
    let pre_expiry: arkret_wire::RealmStateSnapshot = checked_first(pre_expiry);
    state
        .test_persistence()
        .retention_tombstones()
        .put(&coland_storage::RetentionTombstoneRecord {
            event_id: message.authority_commit.event.event_id.to_string(),
            realm_id: realm.to_string(),
            reason: "retention_policy.ttl".into(),
            policy_ttl_seconds: 60,
            expired_at: arkret_canonical::Timestamp::now(),
            tombstoned_at: arkret_canonical::Timestamp::now(),
            sealed: false,
        })
        .await
        .unwrap();
    let (status, value) = snapshot(&state, &token, &realm, None).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let current: arkret_wire::RealmStateSnapshot = checked_first(value);
    verify_snapshot(&state, &current);
    assert_eq!(
        current.visible_stream_heads,
        pre_expiry.visible_stream_heads
    );
    assert_eq!(
        current.retention_and_history_floor,
        pre_expiry.retention_and_history_floor
    );
    assert!(!current.current_state_entries.iter().any(|row| matches!(
        row,
        arkret_wire::CurrentState::Value {
            selector: arkret_wire::CurrentSelector::MessageRevision { .. },
            ..
        }
    )));
    assert_eq!(
        current.current_state_entries,
        pre_expiry.current_state_entries
    );
    for old in [&safe, &current] {
        let (status, value) = snapshot(&state, &token, &realm, Some(&old.snapshot_id)).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(checked_first(value), *old);
    }
    // Expiry of a content-only carrier cannot invalidate the state page.
    let (status, retained) = snapshot(&state, &token, &realm, Some(&pre_expiry.snapshot_id)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(checked_first(retained), pre_expiry);

    // Corrupt/legacy data can exceed a budget that normal admission rejects.
    // The read must fail whole before persisting any signed object or issuance.
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        value: i64,
    }
    let mut conn = pool.get().await.unwrap();
    let count_sql = "SELECT (SELECT COUNT(*) FROM realm_state_snapshots) + (SELECT COUNT(*) FROM realm_state_snapshot_issuances) AS value";
    let count = diesel::sql_query(count_sql)
        .get_result::<Count>(&mut conn)
        .await
        .unwrap()
        .value;
    diesel::sql_query("UPDATE realm_bootstrap_current_states SET value=jsonb_set(value,'{title}',to_jsonb($2::text)) WHERE realm_id=$1 AND state_family='realm_profile'")
        .bind::<diesel::sql_types::Text, _>(realm.as_str())
        .bind::<diesel::sql_types::Text, _>("x".repeat(8 * 1024 * 1024))
        .execute(&mut conn).await.unwrap();
    drop(conn);
    let (status, refusal) = snapshot(&state, &token, &realm, None).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{refusal}");
    assert_eq!(
        refusal["type"],
        "https://arkret.org/problems/payload_too_large"
    );
    assert!(refusal.get("current_state_entries").is_none());
    let mut conn = pool.get().await.unwrap();
    assert_eq!(
        diesel::sql_query(count_sql)
            .get_result::<Count>(&mut conn)
            .await
            .unwrap()
            .value,
        count
    );
}

#[test]
fn sidecar_http_snapshot_discovery_and_bidirectional_scan_keep_private_coordinates() {
    run_http_scenario(sidecar_http_scenario);
}

async fn sidecar_http_scenario() {
    use arkret_wire::{StreamScanDirection, StreamScanRequestBody, StreamScanResponseBody};
    let (state, pool) = coland_test_support::app_state_with_pool(AppConfig {
        development_mode: true,
        ..coland_test_support::app_config()
    });
    let controller = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        state.service_did(),
        "sidecar-http-controller",
    )
    .await;
    let member = ordinary_realm::human_profile::admit_for_station_did(
        &pool,
        state.service_did(),
        "sidecar-http-member",
    )
    .await;
    let unit = ordinary_realm::bootstrap_unit_for_account(
        &uuid::Uuid::now_v7().to_string(),
        &controller,
        &state.service_did(),
    );
    let mut unit = ordinary_realm::source_bootstrap(&pool, unit).await;
    for transaction in &mut unit.transactions {
        seal_commit(&state, &mut transaction.commit);
    }
    unit.validate().unwrap();
    state
        .test_persistence()
        .authority_commits()
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let parent = unit.transactions.last().unwrap();
    let at = parent.commit.committed_at;
    let realm = parent.event.require_realm_id().expect("Realm fixture");
    let actor = ActorId::account(controller.clone());
    let token = session(&state, &controller, "sidecar-http-controller").await;
    let outsider = session(&state, &member, "sidecar-http-member").await;
    let strand = admit(&state, &pool, ordinary_realm::next_request_for_actor(parent, EventKind::StrandCreate, actor.clone(), json!({"object":{"schema":"ak.schema.strand.v1","realm_id":realm,
        "tracks":{"discussion":{"primary":true,"profile":"discussion"}},"metadata":{"title":"Sidecar HTTP source"},"state":"active","created_by":actor,"created_at":arkret_canonical::format_timestamp_canonical(at)}}), at)).await;
    let source = arkret_wire::StrandId::from_event_id(&strand.authority_commit.event.event_id);
    let project = ordinary_realm::Discussion {
        unit: unit.clone(),
        strand_id: source,
        head: strand.clone(),
    };
    let attach = open_personal_stream(&state, &pool, &project, &controller).await;
    let stream = attach.authority_commit.commit.stream_ref.clone();
    let home = attach
        .authority_commit
        .event
        .require_realm_id()
        .expect("Realm fixture");
    assert_ne!(home, realm);
    admit(
        &state,
        &pool,
        ordinary_realm::next_request_for_actor(
            &strand.authority_commit,
            EventKind::MemberState,
            ActorId::account(member.clone()),
            json!({"member_actor_id":ActorId::account(member),"membership":"join"}),
            at,
        ),
    )
    .await;
    for credential in [&token, &outsider] {
        let (status, value) = listing(&state, credential, &realm, 500, None).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let page: RealmStreamPage = serde_json::from_value(value).unwrap();
        page.validate(&realm).unwrap();
        assert_eq!(page.streams.len(), 1);
        assert_eq!(
            page.streams[0].stream_ref(&realm),
            StreamRef::Realm {
                realm_id: realm.clone()
            }
        );
        let (status, value) = snapshot(&state, credential, &realm, None).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert!(
            !value
                .to_string()
                .contains(attach.authority_commit.event.event_id.as_str())
        );
        let signed: arkret_wire::RealmStateSnapshot = checked_first(value);
        verify_snapshot(&state, &signed);
        assert!(
            signed
                .visible_stream_heads
                .iter()
                .all(|head| head.stream_ref != stream)
        );
    }
    for (credential, expected) in [(&token, true), (&outsider, false)] {
        for direction in [
            StreamScanDirection::After(None),
            StreamScanDirection::Before(None),
        ] {
            let request = StreamScanRequestBody {
                stream_ref: stream.clone(),
                direction,
                limit: 1,
            };
            let mut response = TestClient::post("http://server/_arkret/self/streams/scan")
                .add_header("authorization", format!("Bearer {credential}"), true)
                .raw_json(
                    String::from_utf8(arkret_canonical::canonical_json_bytes(&request).unwrap())
                        .unwrap(),
                )
                .send(&service(state.clone()))
                .await;
            let status = response.status_code.unwrap();
            let value: Value = response.take_json().await.unwrap();
            if expected {
                assert_eq!(status, StatusCode::OK, "{value}");
                let scan: StreamScanResponseBody = serde_json::from_value(value).unwrap();
                scan.validate_for_request(&request).unwrap();
                assert_eq!(scan.committed_events.len(), 1);
                assert_eq!(
                    scan.committed_events[0].commit(),
                    &attach.authority_commit.commit
                );
                assert_eq!(scan.readable_floor.as_ref().unwrap().oldest_position, 0);
                assert!(!scan.truncated);
            } else {
                assert_ne!(status, StatusCode::OK);
                assert!(value.get("committed_events").is_none());
                assert!(value.get("readable_floor").is_none());
            }
        }
    }
}

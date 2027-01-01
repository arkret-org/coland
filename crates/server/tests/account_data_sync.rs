//! Account data writes use a caller-signed actor-private Event on an accepted
//! PCR. The fixture never inserts an uncommitted Event as accepted state.

use arkret_wire::{EventKind, ScopeRef};
use coland_http::config::AppConfig;
use coland_http::service;
use coland_http::state::AppState;
use coland_test_support::AppStateTestExt as _;
use coland_test_support::pcr_genesis::PcrGenesisFixture;
use ed25519_dalek::SigningKey;
use salvo::http::StatusCode;
use salvo::test::{ResponseExt, TestClient};
use serde_json::{Value, json};
#[path = "support/holder_grant.rs"]
mod holder_grant;
use coland_storage_postgres::test_fixtures::ordinary_realm;
use holder_grant::admit_local_holder;

const ACCOUNT_DATA_PATH: &str = "/_arkret/self/account-data/ak.push_rules";
const PRIVATE_EVENT_PATH: &str = "/_arkret/self/actor-private-events";
const PRIVATE_EVENT_OPERATION: &str =
    arkret_wire::ServiceOperationId::SELF_ACTOR_PRIVATE_EVENTS_COMMAND_SUBMIT_V1;

fn test_config() -> AppConfig {
    coland_test_support::with_account_projection_channel(
        AppConfig {
            development_mode: true,
            ..coland_test_support::app_config()
        },
        "fixture-channel",
    )
}

async fn account_session(state: &AppState, fixture: &PcrGenesisFixture) -> String {
    fixture
        .admit_into(coland_test_support::AppStateTestExt::test_persistence(state).as_ref())
        .await
        .expect("durable PCR genesis");
    let app = service(state.clone());
    let mut registration = TestClient::post("http://server/_coland/gate/account/project")
        .add_header("authorization", "Bearer fixture-channel", true)
        .add_header("content-type", "application/json", true)
        .body(
            arkret_canonical::canonical_json_bytes(&json!({
                "principal_id": fixture.history.account.principal_id,
                "did": fixture.history.did,
                "primary_localpart": &arkret_canonical::canonical::sha256_hex(fixture.history.did.as_str())[..20],
                "display_name": "Account Data fixture",
            }))
            .unwrap(),
        )
        .send(&app)
        .await;
    let status = registration.status_code;
    let body = registration.take_string().await;
    assert!(
        matches!(status, Some(StatusCode::OK | StatusCode::CONFLICT)),
        "account projection: {body:?}"
    );
    let mut login = TestClient::post("http://server/_coland/gate/auth/dev-login")
        .add_header("content-type", "application/json", true)
        .body(
            arkret_canonical::canonical_json_bytes(&json!({
                "actor": fixture.history.account.principal_id,
                "device_id": fixture.history.founding_device_id,
                "display_name": "Account Data fixture",
            }))
            .unwrap(),
        )
        .send(&app)
        .await;
    assert_eq!(login.status_code, Some(StatusCode::OK));
    let body: Value = login.take_json().await.expect("dev-login JSON");
    body["session_credential"]
        .as_str()
        .expect("session credential")
        .to_owned()
}

/// Exercise account-data CAS without a recovery-unlock slot. The founding
/// policy is selected before signing the device generation and PCR.
fn did_root_holder(station: arkret_wire::Did) -> PcrGenesisFixture {
    use coland_storage_postgres::test_fixtures::device_authorization_history::{
        DeviceHistoryFixture, DeviceHistoryFixtureOptions,
    };
    PcrGenesisFixture::from_history(DeviceHistoryFixture::new_with_policy(
        station,
        DeviceHistoryFixtureOptions {
            local_id: format!("pcr-{}", uuid::Uuid::now_v7().simple()),
            ..Default::default()
        },
        |policy| {
            policy
                .methods
                .retain(|method| matches!(method, arkret_models_crypto::RecoveryMethod::DidRoot))
        },
    ))
}

fn signed_account_data_event(
    state: &AppState,
    fixture: &PcrGenesisFixture,
    key: &str,
) -> arkret_wire::Event {
    let actor = arkret_wire::ActorId::account(fixture.history.account.clone());
    let encrypted = arkret_crypto::account_data_crypto::seal_account_data_value_with_nonce(
        &[7; 32],
        &actor,
        key,
        &json!({"enabled": true}),
        [9; 24],
    )
    .expect("encrypted account data value");
    let realm_id = fixture.unit.transactions[0]
        .event
        .require_realm_id()
        .expect("Realm fixture");
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::AccountDataSet.as_str(),
        ScopeRef::Realm { realm_id },
        fixture.history.account.principal_id.clone(),
        state.service_core_id(),
        json!({
            "key": key,
            "expected_server_revision": "0",
            "encrypted_payload": encrypted,
        }),
        arkret_canonical::Timestamp::now(),
    )
    .expect("typed account data Event");
    coland_test_support::signed_event::sign_fixture_event(
        event,
        fixture.history.did.as_str(),
        fixture.history.founding_device_id.as_str(),
        fixture.history.founding_device_signing_seed,
    )
}

fn signed_account_data_tombstone(
    state: &AppState,
    fixture: &PcrGenesisFixture,
    key: &str,
    expected_revision: u64,
) -> arkret_wire::Event {
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::AccountDataSet.as_str(),
        ScopeRef::Realm {
            realm_id: fixture.unit.transactions[0]
                .event
                .require_realm_id()
                .expect("Realm fixture"),
        },
        fixture.history.account.principal_id.clone(),
        state.service_core_id(),
        json!({
            "key": key,
            "expected_server_revision": (expected_revision).to_string(),
            "tombstone": true,
        }),
        arkret_canonical::Timestamp::now(),
    )
    .expect("typed account data tombstone Event");
    coland_test_support::signed_event::sign_fixture_event(
        event,
        fixture.history.did.as_str(),
        fixture.history.founding_device_id.as_str(),
        fixture.history.founding_device_signing_seed,
    )
}

struct GrantSession {
    state: AppState,
    token: String,
    holder_key: SigningKey,
}

async fn account_grant_session(fixture: &PcrGenesisFixture) -> GrantSession {
    account_grant_session_at(fixture, None).await
}

async fn account_grant_session_at(
    fixture: &PcrGenesisFixture,
    base: Option<String>,
) -> GrantSession {
    let scopes = {
        let mut scopes = vec![
            PRIVATE_EVENT_OPERATION,
            arkret_wire::ServiceOperationId::SELF_ACCOUNT_DATA_RESOURCE_GET_V1,
            arkret_wire::ServiceOperationId::SELF_ACCOUNT_DATA_READ_LIST_V1,
            arkret_wire::ServiceOperationId::SELF_COMMITTED_EVENT_RESOURCE_GET_V1,
            arkret_wire::ServiceOperationId::SELF_REALM_LINK_READ_LIST_V1,
            "ak.self.read_cursor.read.list.v1",
        ];
        scopes.sort();
        scopes.dedup();
        scopes
    };
    let mut config = test_config();
    if let Some(base) = base {
        config.public_base_url = base;
    }
    let (token, holder_key) = holder_grant::configure_grant(
        &mut config,
        fixture,
        &scopes,
        format!("ak:session:{}", uuid::Uuid::now_v7().simple()),
    )
    .await;
    let state = coland_test_support::app_state(config);
    admit_local_holder(&state, fixture).await;
    GrantSession {
        state,
        token,
        holder_key,
    }
}

/// Exercise the public SDK over TCP against the production router and real PG.
/// Service-owned cells have no holder Event and must still be enumerable.
#[tokio::test]
async fn sdk_lists_live_cas_only_and_encrypted_registers_without_disclosing_internal_or_other_holder_rows()
 {
    use salvo::conn::Listener;
    let acceptor = salvo::conn::TcpListener::new("127.0.0.1:0")
        .try_bind()
        .await
        .unwrap();
    let address = acceptor.local_addr().unwrap();
    let base = format!("http://{address}");
    let mut config = test_config();
    config.public_base_url = base.clone();
    let service_did = coland_test_support::fixture_service_identity(&config)
        .identity()
        .unwrap()
        .did
        .clone();
    let fixture = did_root_holder(service_did);
    let session = account_grant_session_at(&fixture, Some(base.clone())).await;
    let persistence = session.state.test_persistence();
    let holder = arkret_wire::ActorId::account(fixture.history.account.clone()).to_string();
    let other_fixture = PcrGenesisFixture::new(session.state.service_did());
    admit_local_holder(&session.state, &other_fixture).await;
    let other = arkret_wire::ActorId::account(other_fixture.history.account.clone()).to_string();
    assert_ne!(holder, other);
    let now = arkret_canonical::Timestamp::now();
    for (actor, key, tombstone) in [
        (holder.as_str(), "ak.account.invite_delivery", false),
        (holder.as_str(), "ak.account.holder_quarantine", true),
        (holder.as_str(), "ak.internal.test", false),
        (other.as_str(), "ak.account.invite_delivery", false),
    ] {
        persistence
            .account_data()
            .compare_and_set(
                &coland_storage::AccountDataRecord {
                    actor: actor.into(),
                    account_data_key: key.into(),
                    revision: 1,
                    payload: if key == "ak.account.invite_delivery" {
                        serde_json::to_value(
                            arkret_models_kernel::governance::invite_addressing::InviteDelivery::new(now, Vec::new()),
                        ).unwrap()
                    } else { Value::Null },
                    tombstone,
                    updated_at: now,
                },
                0,
            )
            .await
            .unwrap();
    }
    let event = signed_account_data_event(&session.state, &fixture, "ak.push_rules");
    let (status, outcome) = session
        .request(
            "POST",
            PRIVATE_EVENT_OPERATION,
            Some(
                serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(
                    event.clone(),
                ))
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{outcome}");
    let position = persistence
        .account_data()
        .latest_change_position(&holder)
        .await
        .unwrap();
    let state = session.state.clone();
    let server = tokio::spawn(async move {
        salvo::Server::new(acceptor).serve(service(state)).await;
    });
    let token = session.token.clone();
    let key = session.holder_key.clone();
    let client = arkret_http_client::Client::builder(url::Url::parse(&base).unwrap())
        .allow_insecure_localhost()
        .auth(arkret_http_client::Auth::Dpop(
            arkret_http_client::DpopAuth::with_dpop_token(token.clone(), move |request| {
                arkret_signatures::dpop::build_dpop_proof(&request, &key)
                    .map(|proof| proof.header_value)
                    .map_err(|error| arkret_http_client::Error::Protocol(error.to_string()))
            }),
        ))
        .build()
        .unwrap();
    for _ in 0..2 {
        let list = client
            .account_data_list(&arkret_wire::cursor::PageQuery::default())
            .await
            .unwrap();
        assert_eq!(list.account_data_entries.len(), 2, "{list:?}");
        let cas = list
            .account_data_entries
            .iter()
            .find(|row| row.account_data_key == "ak.account.invite_delivery")
            .unwrap();
        let read = client
            .account_data_get(&cas.account_data_key)
            .await
            .unwrap();
        assert_eq!(&read, cas);
        let encrypted = list
            .account_data_entries
            .iter()
            .find(|row| row.account_data_key == "ak.push_rules")
            .unwrap();
        assert_eq!(encrypted.content, event.payload["encrypted_payload"]);
        assert_eq!(encrypted.revision, 1);
    }
    assert_eq!(
        persistence
            .account_data()
            .latest_change_position(&holder)
            .await
            .unwrap(),
        position
    );
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn account_data_pages_keep_the_frozen_cut_and_require_an_explicit_restart() {
    use arkret_models_identity::account::AccountDataPage;

    // client-sync §12.2: the wire cursor is live in all three cases.
    // The binding or its frozen window is missing or no longer matches.
    fn assert_cursor_mismatch(status: StatusCode, body: Value) {
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let problem: arkret_wire::Problem = serde_json::from_value(body).unwrap();
        assert_eq!(problem.status, 400);
        assert_eq!(
            problem.error_code(),
            Some(arkret_wire::ErrorCode::StreamResyncRequired)
        );
        assert_eq!(
            problem.diagnostic_code(),
            arkret_wire::ReasonCode::CURSOR_INTEGRITY_INVALID
        );
    }

    let fixture = did_root_holder(
        coland_test_support::fixture_service_identity(&test_config())
            .identity()
            .unwrap()
            .did
            .clone(),
    );
    let session = account_grant_session(&fixture).await;
    let holder = arkret_wire::ActorId::account(fixture.history.account.clone()).to_string();
    let now = arkret_canonical::Timestamp::now();
    session
        .state
        .test_persistence()
        .account_data()
        .compare_and_set(
            &coland_storage::AccountDataRecord {
                actor: holder,
                account_data_key: "ak.account.invite_delivery".into(),
                revision: 1,
                payload: serde_json::to_value(
                    arkret_models_kernel::governance::invite_addressing::InviteDelivery::new(
                        now,
                        Vec::new(),
                    ),
                )
                .unwrap(),
                tombstone: false,
                updated_at: now,
            },
            0,
        )
        .await
        .unwrap();
    let event = signed_account_data_event(&session.state, &fixture, "ak.push_rules");
    let (status, body) = session
        .request(
            "POST",
            PRIVATE_EVENT_OPERATION,
            Some(
                serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(
                    event.clone(),
                ))
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let operation = arkret_wire::ServiceOperationId::SELF_ACCOUNT_DATA_READ_LIST_V1;
    let (status, first) = session
        .request_path("GET", "/_arkret/self/account-data?limit=1", operation, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let first: AccountDataPage = serde_json::from_value(first).unwrap();
    first.validate().unwrap();
    assert_eq!(
        first.account_data_entries[0].account_data_key,
        "ak.account.invite_delivery"
    );
    assert!(first.has_more);
    let cursor = first.next_cursor.unwrap();
    let continuation = |limit: &str| {
        let query = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("limit", limit)
            .append_pair("cursor", &cursor)
            .finish();
        format!("/_arkret/self/account-data?{query}")
    };
    let removed = signed_account_data_tombstone(&session.state, &fixture, "ak.push_rules", 1);
    let (status, body) = session
        .request(
            "POST",
            PRIVATE_EVENT_OPERATION,
            Some(
                serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(
                    removed,
                ))
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, changed_query) = session
        .request_path("GET", &continuation("2"), operation, None)
        .await;
    assert_cursor_mismatch(status, changed_query);
    let (status, second) = session
        .request_path("GET", &continuation("1"), operation, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    let second: AccountDataPage = serde_json::from_value(second).unwrap();
    second.validate().unwrap();
    assert_eq!(second.account_data_entries.len(), 1);
    assert_eq!(
        second.account_data_entries[0].account_data_key,
        "ak.push_rules"
    );
    assert_eq!(
        second.account_data_entries[0].content,
        event.payload["encrypted_payload"]
    );
    assert_eq!(second.account_data_entries[0].revision, 1);
    assert!(!second.has_more);
    assert!(second.next_cursor.is_none());
    let persistence = session.state.test_persistence();
    let store = persistence.sync_cursors();
    let handle = arkret_server::CursorAuthority::decode_stream(&cursor)
        .unwrap()
        .h;
    let binding = store.get(&handle).await.unwrap().unwrap();
    // Synthetic GC removes both records while the wire token remains unexpired.
    store
        .prune_expired(now.as_millisecond() + 7_200_000)
        .await
        .unwrap();
    assert!(store.get(&handle).await.unwrap().is_none());
    let (status, missing_handle) = session
        .request_path("GET", &continuation("1"), operation, None)
        .await;
    assert_cursor_mismatch(status, missing_handle);

    // Restore only the original binding to isolate loss of the underlying cut.
    store.upsert(&binding).await.unwrap();
    let (status, missing_cut) = session
        .request_path("GET", &continuation("1"), operation, None)
        .await;
    assert_cursor_mismatch(status, missing_cut);
    let (status, restarted) = session
        .request_path("GET", "/_arkret/self/account-data?limit=1", operation, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{restarted}");
    let restarted: AccountDataPage = serde_json::from_value(restarted).unwrap();
    restarted.validate().unwrap();
    assert_eq!(restarted.account_data_entries.len(), 1);
    assert_eq!(
        restarted.account_data_entries[0].account_data_key,
        "ak.account.invite_delivery"
    );
    assert!(!restarted.has_more);
    let (status, forbidden_filter) = session
        .request_path(
            "GET",
            "/_arkret/self/account-data?key_prefix=ak",
            operation,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{forbidden_filter}");
    let forbidden_filter: arkret_wire::Problem = serde_json::from_value(forbidden_filter).unwrap();
    assert_eq!(
        forbidden_filter.error_code(),
        Some(arkret_wire::ErrorCode::InvalidRequest)
    );
    assert_eq!(
        forbidden_filter.diagnostic_code(),
        arkret_wire::ReasonCode::PARAM_INVALID
    );
}

impl GrantSession {
    async fn request(
        &self,
        method: &str,
        operation: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let path = match operation {
            PRIVATE_EVENT_OPERATION => PRIVATE_EVENT_PATH,
            _ => ACCOUNT_DATA_PATH,
        };
        self.request_path(method, path, operation, body).await
    }

    async fn request_path(
        &self,
        method: &str,
        path: &str,
        operation: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let route = path.split_once('?').map_or(path, |(route, _)| route);
        assert!(
            arkret_wire::ServiceOperationId::from_wire(operation)
                .unwrap()
                .matches_http_request(method, route),
            "{method} {route} differs from {operation}"
        );
        let htu = format!(
            "{}{}",
            self.state.config().public_base_url.trim_end_matches('/'),
            path.split('?').next().unwrap()
        );
        let proof = arkret_signatures::dpop::build_dpop_proof(
            &arkret_signatures::dpop::DpopProofRequest::new(method, htu)
                .access_token(self.token.clone()),
            &self.holder_key,
        )
        .expect("DPoP proof builds");
        let url = format!("http://server{path}");
        let request = match method {
            "PUT" => TestClient::put(url),
            "DELETE" => TestClient::delete(url),
            "GET" => TestClient::get(url),
            "POST" => TestClient::post(url),
            _ => panic!("unexpected method"),
        }
        .add_header("authorization", format!("DPoP {}", self.token), true)
        .add_header("dpop", proof.header_value, true);
        let request = if let Some(body) = body {
            request
                .add_header("content-type", "application/json", true)
                .body(arkret_canonical::canonical_json_bytes(&body).unwrap())
        } else {
            request
        };
        let mut response = request.send(&service(self.state.clone())).await;
        let status = response.status_code.expect("HTTP status");
        let body = response.take_json().await.expect("JSON body");
        (status, body)
    }
}

/// The PCR genesis is admitted as a three-Event/three-StreamCommit authority unit;
/// only its authorized founding device signs these actor-private Events.
/// The resource handlers must preserve the exact retry, revision CAS and
/// tombstone visibility rules over that accepted producer history.
#[tokio::test]
async fn recovery_unlock_rejects_uncovered_encrypted_writes_without_advancing_the_cursor() {
    let station = coland_test_support::fixture_service_identity(&test_config())
        .identity()
        .unwrap()
        .did
        .clone();
    let fixture = PcrGenesisFixture::new(station);
    let session = account_grant_session(&fixture).await;
    let persistence = session.state.test_persistence();
    let holder = arkret_wire::ActorId::account(fixture.history.account.clone()).to_string();
    let key = arkret_wire::AccountDataKey::PUSH_RULES;
    let before = persistence
        .account_data()
        .latest_change_position(&holder)
        .await
        .unwrap();
    let event = signed_account_data_event(&session.state, &fixture, key);
    let body =
        serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(event)).unwrap();
    let (status, rejection) = session
        .request("POST", PRIVATE_EVENT_OPERATION, Some(body))
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{rejection}");
    assert_eq!(rejection["reason_code"], "account_data_key_not_backed_up");
    assert!(
        persistence
            .account_data()
            .get(&holder, key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        persistence
            .account_data()
            .latest_change_position(&holder)
            .await
            .unwrap(),
        before
    );
}

#[tokio::test]
async fn signed_account_data_round_trip_enforces_cas_and_tombstone() {
    let service_did = coland_test_support::fixture_service_identity(&test_config())
        .identity()
        .expect("fixture Station identity")
        .did
        .clone();
    let fixture = did_root_holder(service_did);
    let session = account_grant_session(&fixture).await;
    let key = arkret_wire::AccountDataKey::PUSH_RULES;
    let set = signed_account_data_event(&session.state, &fixture, key);
    let body = serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(
        set.clone(),
    ))
    .unwrap();
    let (status, created) = session
        .request("POST", PRIVATE_EVENT_OPERATION, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    assert_eq!(created["revision"], "1", "{created}");
    assert_eq!(created["event_kind"], "ak.account_data.set", "{created}");
    assert_eq!(
        created["accepted_event_id"],
        set.event_id.as_str(),
        "{created}"
    );
    assert!(created.get("content").is_none(), "{created}");

    let (status, replay) = session
        .request("POST", PRIVATE_EVENT_OPERATION, Some(body.clone()))
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay, created);

    let stale = signed_account_data_event(&session.state, &fixture, key);
    let (status, conflict) = session
        .request(
            "POST",
            PRIVATE_EVENT_OPERATION,
            Some(
                serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(stale))
                    .unwrap(),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{conflict}");
    assert_eq!(
        conflict["type"].as_str().and_then(|v| v.rsplit('/').next()),
        Some("cas_conflict"),
        "{conflict}"
    );

    let (status, read) = session
        .request(
            "GET",
            arkret_wire::ServiceOperationId::SELF_ACCOUNT_DATA_RESOURCE_GET_V1,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["revision"], "1", "{read}");
    assert_eq!(read["content"], set.payload["encrypted_payload"], "{read}");
    assert_eq!(conflict["account_data_key"], key, "{conflict}");
    assert_eq!(conflict["current_revision"], "1", "{conflict}");
    assert_eq!(conflict["current_entry"], read, "{conflict}");

    let tombstone = signed_account_data_tombstone(&session.state, &fixture, key, 1);
    let (status, deleted) = session
        .request(
            "POST",
            PRIVATE_EVENT_OPERATION,
            Some(
                serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(
                    tombstone,
                ))
                .unwrap(),
            ),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{deleted}");
    assert_eq!(deleted["revision"], "2", "{deleted}");

    let (status, missing) = session
        .request(
            "GET",
            arkret_wire::ServiceOperationId::SELF_ACCOUNT_DATA_RESOURCE_GET_V1,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{missing}");
    assert_eq!(missing["current_revision"], "2", "{missing}");
    let (status, replay_after_delete) = session
        .request("POST", PRIVATE_EVENT_OPERATION, Some(body))
        .await;
    assert_eq!(status, StatusCode::OK, "{replay_after_delete}");
    assert_eq!(replay_after_delete, created);
}

#[tokio::test]
async fn account_projection_writes_use_only_the_internal_channel() {
    let state = coland_test_support::app_state(test_config());
    let fixture = PcrGenesisFixture::new(state.service_did());
    fixture
        .admit_into(coland_test_support::AppStateTestExt::test_persistence(&state).as_ref())
        .await
        .expect("durable PCR genesis");
    let station = service(state);
    let principal = fixture.history.account.principal_id;
    let writes = [(
        "http://server/_coland/gate/account/project".to_owned(),
        json!({"principal_id": principal, "did": fixture.history.did, "primary_localpart":"fixture"}),
    )];
    for (path, body) in writes {
        for (credential, accepted) in [("fixture-webvh", false), ("fixture-channel", true)] {
            let response = TestClient::post(&path)
                .add_header("authorization", format!("Bearer {credential}"), true)
                .json(&body)
                .send(&station)
                .await;
            let status = response.status_code.expect("response status");
            if accepted {
                assert!(status.is_success(), "{path}: {status}");
            } else {
                assert_eq!(status, StatusCode::UNAUTHORIZED, "{path}");
            }
        }
    }
}

/// `device-lifecycle.md` §10.1: a verified device_summary's provenance is
/// exactly `verification_source` plus `authorized_event_ref`, so the account
/// projection returns the verified founding device instead of failing closed.
#[tokio::test]
async fn verified_device_summary_carries_only_authorization_provenance() {
    let state = coland_test_support::app_state(test_config());
    let fixture = PcrGenesisFixture::new(state.service_did());
    fixture
        .admit_into(coland_test_support::AppStateTestExt::test_persistence(&state).as_ref())
        .await
        .expect("durable PCR genesis");
    let app = service(state.clone());
    let mut projection = TestClient::post("http://server/_coland/gate/account/project")
        .add_header("authorization", "Bearer fixture-channel", true)
        .add_header("content-type", "application/json", true)
        .body(
            arkret_canonical::canonical_json_bytes(&json!({
                "principal_id": fixture.history.account.principal_id,
                "did": fixture.history.did,
                "primary_localpart": &arkret_canonical::canonical::sha256_hex(fixture.history.did.as_str())[..20],
                "display_name": "Device summary fixture",
            }))
            .unwrap(),
        )
        .send(&app)
        .await;
    let status = projection.status_code;
    let body: Value = projection
        .take_json()
        .await
        .expect("account projection JSON");
    assert_eq!(status, Some(StatusCode::OK), "account projection: {body}");
    let device = body["devices"]
        .as_array()
        .expect("account projection devices")
        .iter()
        .find(|device| device["device_id"] == fixture.history.founding_device_id.as_str())
        .unwrap_or_else(|| panic!("the founding device is listed: {body}"));
    assert_eq!(device["verification_state"], "verified", "{device}");
    assert!(device["verification_source"].is_string(), "{device}");
    assert!(
        device["authorized_event_id"]
            .as_str()
            .is_some_and(|reference| reference.starts_with("ak:event:")),
        "{device}"
    );
    assert!(
        device.get("signer_resolution_evidence_ref").is_none(),
        "device_summary carries no signer evidence reference: {device}"
    );
}

/// An account-data write is an actor-private Event whose producer is the
/// holder's device under a standard DPoP SessionGrant. A development bearer
/// session binds no device grant, so it cannot produce the Event and nothing
/// is stored. The admitted path runs live in Cotest `protocol_payloads`.
#[tokio::test]
async fn development_bearer_session_cannot_produce_account_data_events() {
    let state = coland_test_support::app_state(test_config());
    let fixture = PcrGenesisFixture::new(state.service_did());
    let token = account_session(&state, &fixture).await;
    let app = service(state.clone());
    let key = arkret_wire::AccountDataKey::PUSH_RULES;
    let event = signed_account_data_event(&state, &fixture, key);
    let mut response = TestClient::post(format!("http://server{PRIVATE_EVENT_PATH}"))
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("content-type", "application/json", true)
        .body(
            arkret_canonical::canonical_json_bytes(
                &arkret_wire::ActorPrivateEventSubmitRequestBody::new(event),
            )
            .unwrap(),
        )
        .send(&app)
        .await;
    let status = response.status_code;
    let body: Value = response.take_json().await.unwrap();
    assert_eq!(status, Some(StatusCode::FORBIDDEN), "{body}");
    let actor = arkret_wire::ActorId::account(fixture.history.account.clone()).to_string();
    assert!(
        state
            .test_persistence()
            .account_data()
            .get(&actor, key)
            .await
            .expect("account data read")
            .is_none(),
        "a refused producer writes nothing"
    );
}

#[tokio::test]
async fn account_data_write_rejects_another_actors_signed_event() {
    let service_did = coland_test_support::fixture_service_identity(&test_config())
        .identity()
        .unwrap()
        .did
        .clone();
    let holder = PcrGenesisFixture::new(service_did);
    let session = account_grant_session(&holder).await;
    let other = PcrGenesisFixture::new(session.state.service_did());
    other
        .admit_into(coland_test_support::AppStateTestExt::test_persistence(&session.state).as_ref())
        .await
        .expect("second accepted PCR");
    let key = arkret_wire::AccountDataKey::PUSH_RULES;
    let event = signed_account_data_event(&session.state, &other, key);
    let (status, body) = session
        .request(
            "POST",
            PRIVATE_EVENT_OPERATION,
            Some(
                serde_json::to_value(arkret_wire::ActorPrivateEventSubmitRequestBody::new(event))
                    .unwrap(),
            ),
        )
        .await;
    assert!(
        matches!(status, StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST),
        "holder isolation must reject a different actor's Event: {body}"
    );
    for account in [&holder.history.account, &other.history.account] {
        assert!(
            session
                .state
                .test_persistence()
                .account_data()
                .get(
                    &arkret_wire::ActorId::account(account.clone()).to_string(),
                    key
                )
                .await
                .unwrap()
                .is_none(),
            "holder isolation refuses before writing either account"
        );
    }
}

#[tokio::test]
async fn signed_read_cursor_round_trip_replays_without_entering_the_realm_log() {
    let service_did = coland_test_support::fixture_service_identity(&test_config())
        .identity()
        .unwrap()
        .did
        .clone();
    let fixture = PcrGenesisFixture::new(service_did);
    let session = account_grant_session(&fixture).await;
    let persistence = session.state.test_persistence();
    let mut unit = ordinary_realm::bootstrap_unit_for_account(
        &format!("read-cursor-{}", uuid::Uuid::now_v7()),
        &fixture.history.account,
        &session.state.service_did(),
    );
    let identity = coland_test_support::fixture_service_identity(session.state.config());
    let station_key = SigningKey::from_bytes(&coland_test_support::fixture_signing_seed(
        session.state.config(),
        &identity,
    ));
    let mut previous = None;
    // Freeze the real device source before signing each final Station Commit.
    for (index, transaction) in unit.transactions.iter_mut().enumerate() {
        transaction.event.producer_proof = None;
        transaction.event = coland_test_support::signed_event::sign_fixture_event(
            transaction.event.clone(),
            fixture.history.did.as_str(),
            fixture.history.founding_device_id.as_str(),
            fixture.history.founding_device_signing_seed,
        );
        transaction.producer_signer_fact = persistence
            .authority_commits()
            .prepare_account_device_signer_fact(&transaction.event, transaction.commit.committed_at)
            .await
            .unwrap()
            .map(Into::into);
        assert!(transaction.producer_signer_fact.is_some());
        transaction.commit.producer_signer_fact_digest = transaction
            .producer_signer_fact
            .as_ref()
            .map(|fact| fact.digest().unwrap());
        transaction.commit.previous_commit_ref = previous;
        transaction.commit.commit_id =
            arkret_wire::StreamCommitId::from_digest(arkret_canonical::sha256_bytes(
                arkret_canonical::canonical_json_bytes(
                    &arkret_canonical::canonical::unsigned_value(
                        &transaction.commit,
                        &["commit_id", "signature"],
                    )
                    .unwrap(),
                )
                .unwrap(),
            ));
        transaction.commit.signature = arkret_signatures::detached_object::sign_detached_object(
            &arkret_canonical::canonical::unsigned_value(&transaction.commit, &["signature"])
                .unwrap(),
            arkret_wire::DetachedSignatureContext::StreamCommit,
            arkret_wire::DidUrl::new(format!("{}#station-signing", session.state.service_did()))
                .unwrap(),
            transaction.commit.committed_at,
            &station_key,
        )
        .unwrap();
        previous = Some(transaction.commit.commit_id.clone());
        unit.submission.events[index] =
            arkret_wire::EventAdmissionSubmission::new(transaction.event.clone());
    }
    unit.exact_request_body = arkret_canonical::canonical_json_bytes(
        &arkret_models_kernel::authority_commit::SelfAuthoritySubmitRequestBody::OrdinaryRealmBootstrap(
            unit.submission.clone(),
        ).http_body(),
    )
    .unwrap();
    unit.validate().unwrap();
    persistence
        .authority_commits()
        .admit_ordinary_realm_bootstrap_unit(&unit, unit.transactions[0].commit.committed_at)
        .await
        .unwrap();
    let initial = unit.transactions.last().unwrap();
    let realm_id = initial.event.require_realm_id().expect("Realm fixture");
    let event = arkret_wire::test_support::raw_event_at(
        EventKind::ReadCursorAdvance.as_str(),
        ScopeRef::Realm {
            realm_id: realm_id.clone(),
        },
        fixture.history.account.principal_id.clone(),
        session.state.service_core_id(),
        json!({
            "read_scope":{"kind":"realm"},
            "position":{"event_id":initial.event.event_id,"hlc":"019041000000-0001-1dae0001"},
        }),
        arkret_canonical::Timestamp::now(),
    )
    .unwrap();
    let event = coland_test_support::signed_event::sign_fixture_event(
        event,
        fixture.history.did.as_str(),
        fixture.history.founding_device_id.as_str(),
        fixture.history.founding_device_signing_seed,
    );
    let advance_id = event.event_id.clone();
    let created_at = arkret_canonical::format_timestamp_canonical(event.created_at);
    let body = arkret_wire::ActorPrivateEventSubmitRequestBody::new(event);
    let body = serde_json::to_value(body).unwrap();
    let (status, first) = session
        .request_path(
            "POST",
            PRIVATE_EVENT_PATH,
            PRIVATE_EVENT_OPERATION,
            Some(body.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    assert_eq!(
        first["marker"]["position"]["event_id"],
        initial.event.event_id.as_str()
    );
    assert_eq!(first["event_kind"], "ak.read_cursor.advance");
    assert_eq!(first["accepted_event_id"], advance_id.as_str());
    assert_eq!(first["marker"]["updated_at"], created_at);
    assert_eq!(first["marker"]["winner_sequence"], "1");
    let (status, replay) = session
        .request_path(
            "POST",
            PRIVATE_EVENT_PATH,
            PRIVATE_EVENT_OPERATION,
            Some(body),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay, first);
    let (status, list) = session
        .request_path(
            "GET",
            &format!("/_arkret/self/read-cursors?realm_id={realm_id}"),
            "ak.self.read_cursor.read.list.v1",
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    assert_eq!(list["markers"], json!([first["marker"]]));
    let stream = arkret_wire::StreamRef::Realm { realm_id };
    assert_eq!(
        persistence
            .authority_commits()
            .stream_head(&stream)
            .await
            .unwrap()
            .unwrap()
            .commit_id,
        initial.commit.commit_id
    );
    assert!(
        persistence
            .events()
            .get(advance_id.as_str())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        persistence
            .authority_commits()
            .committed_event(&advance_id)
            .await
            .unwrap()
            .is_none()
    );
}

mod realm_read_cases;

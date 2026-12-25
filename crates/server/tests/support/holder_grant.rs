use coland_http::config::AppConfig;
use coland_http::state::AppState;
use coland_test_support::AppStateTestExt as _;
use coland_test_support::pcr_genesis::PcrGenesisFixture;
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const INTROSPECTION_PATH: &str = "/_coauth/internal/session-grants/introspect";
async fn spawn_introspection_mock(outcome: Value) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("introspection mock binds");
    let address = listener.local_addr().expect("introspection mock address");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let body = serde_json::to_vec(&outcome).expect("serialize introspection outcome");
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut expected = None;
                loop {
                    let mut chunk = [0_u8; 2048];
                    let read = stream
                        .read(&mut chunk)
                        .await
                        .expect("read introspection request");
                    assert!(read > 0, "introspection request ended early");
                    request.extend_from_slice(&chunk[..read]);
                    if expected.is_none()
                        && let Some(index) = request.windows(4).position(|part| part == b"\r\n\r\n")
                    {
                        let headers = String::from_utf8_lossy(&request[..index]);
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .and_then(|value| value.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        expected = Some(index + 4 + length);
                    }
                    if expected.is_some_and(|total| request.len() >= total) {
                        break;
                    }
                }
                let split = request
                    .windows(4)
                    .position(|part| part == b"\r\n\r\n")
                    .unwrap();
                let resolve = request.starts_with(b"POST /_arkret/peer/account-status/resolve ");
                let body = if resolve {
                    let query: Value = serde_json::from_slice(&request[split + 4..]).unwrap();
                    serde_json::to_vec(&json!({"account_authority_id":query["account_authority_id"], "account_id":query["account_id"], "records":[], "has_more":false})).unwrap()
                } else {
                    body
                };
                let headers = if resolve {
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    )
                } else {
                    coland_test_support::introspection::signed_response_headers(&request, &body)
                };
                stream.write_all(headers.as_bytes()).await.unwrap();
                stream.write_all(&body).await.unwrap();
            });
        }
    });
    format!("http://{address}")
}

pub async fn configure_grant(
    config: &mut AppConfig,
    fixture: &PcrGenesisFixture,
    scopes: &[&str],
    revocation_ref: String,
) -> (String, SigningKey) {
    let holder_key = SigningKey::from_bytes(&Sha256::digest(b"account-data-sync").into());
    let token = arkret_identifiers::SessionGrantSecret::from_bytes(
        Sha256::digest(uuid::Uuid::now_v7().as_bytes()).into(),
    )
    .into_string();
    let holder_jwk =
        arkret_signatures::JsonWebKey::from_ed25519_verifying_key(&holder_key.verifying_key());
    let cnf_jkt = arkret_signatures::dpop::dpop_jwk_thumbprint(&holder_jwk).expect("holder jkt");
    let device_id = fixture.history.founding_device_id.clone();
    let origin = spawn_introspection_mock(json!({
        "active": true,
        "status": "active",
        "proof_required": false,
        "one_time_use_consumed": false,
        "evaluated_at": arkret_canonical::Timestamp::now(),
        "grant": {
            "id": arkret_identifiers::SessionGrantId::new(format!("ak:session_grant:{}", uuid::Uuid::now_v7())).unwrap(),
            "issuer_id": fixture.history.account.station_id,
            "account_id": fixture.history.account,
            "device_id": device_id,
            "audience_id": fixture.history.account.station_id,
            "scopes": scopes,
            "session_anchor_at": arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1)),
            "not_before": arkret_canonical::format_timestamp_canonical(arkret_canonical::Timestamp::now() - jiff::SignedDuration::from_secs(1)),
            "session_chain_handle": format!("session-{}",uuid::Uuid::now_v7()),
            "expires_at": arkret_canonical::format_timestamp_canonical(
                arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(5),
            ),
            "revocation_ref": revocation_ref,
            "session_public_key": format!(
                "{{\"crv\":\"Ed25519\",\"kty\":\"OKP\",\"x\":\"{}\"}}",
                arkret_canonical::base64url_encode(holder_key.verifying_key().to_bytes()),
            ),
            "cnf_jkt": cnf_jkt,
            "credential_class": "standard",
            "holder_binding": {"kind": "human_device", "device_binding": device_id},
            "device_binding": {
                "device_id": device_id,
                "authorization_event_id": fixture.history.events[1].event_id,
                "device_generation": 1,
            },
        }
    }))
    .await;
    config.session_grant_introspection_url = Some(format!("{origin}{INTROSPECTION_PATH}"));
    config.account_authority_url = Some(origin);
    coland_test_support::introspection::pin_issuer(config);
    config.register_test_internal_authority_channel("account-data-sync".to_owned());
    (token, holder_key)
}

pub async fn admit_local_holder(state: &AppState, fixture: &PcrGenesisFixture) {
    fixture
        .admit_into(coland_test_support::AppStateTestExt::test_persistence(state).as_ref())
        .await
        .expect("accepted PCR genesis");
    state
        .test_persistence()
        .accounts()
        .put(&coland_storage::AccountRecord {
            pk: coland_storage::AccountPk(0),
            principal_id: fixture.history.account.principal_id.clone(),
            station_id: state.service_core_id(),
            localpart: format!("account-data-{}", uuid::Uuid::now_v7().simple()),
            display_name: None,
            biography: None,
            avatar_blob_ref: None,
            created_at: arkret_canonical::Timestamp::now(),
        })
        .await
        .expect("seed local private holder");
}

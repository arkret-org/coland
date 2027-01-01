//! Integration tests — canonical `ak.self.blob.command.upload.v1`.
//!
//! Spec: `blob-operations.schema.json#/$defs/blob_upload_request_body` is a
//! closed body carried as `multipart/form-data` (`crypto-media/media-and-blob.md`
//! §2). Every member is a form part; members outside the schema, repeated
//! members and schema-invalid values are `schema_violation`
//! (`sync/service-http-binding.md` §6).

use arkret_wire::{ErrorCode, Problem, ReasonCode};
use serde_json::json;

use super::common::*;

fn assert_blob_problem(body: Value, status: u16, code: ErrorCode, reason: ReasonCode) {
    let problem: Problem = serde_json::from_value(body).expect("valid Arkret problem details");
    assert_eq!(problem.status, status);
    assert_eq!(problem.error_code(), Some(code));
    assert_eq!(
        problem
            .extensions
            .get("reason_code")
            .and_then(Value::as_str),
        Some(reason.as_str())
    );
}

#[test]
fn storage_encryption_is_required_and_ciphertext_cannot_be_presigned() {
    run_on_test_runtime(
        "storage_encryption_is_required_and_ciphertext_cannot_be_presigned",
        storage_encryption_is_required_and_ciphertext_cannot_be_presigned_body,
    );
}

async fn storage_encryption_is_required_and_ciphertext_cannot_be_presigned_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;
    let content = || Part::Content {
        filename: None,
        content_type: Some("application/octet-stream"),
        bytes: b"encrypted bytes",
    };
    let scheme = r#"{"encryption_profile":"ak.blob.stream_aead.v1"}"#;
    let invalid = vec![
        vec![content(), Part::Text("size_bytes", "15")],
        vec![
            content(),
            Part::Text("size_bytes", "15"),
            Part::Text("encryption", "{}"),
        ],
        vec![
            content(),
            Part::Text("size_bytes", "15"),
            Part::Text("encryption", r#"{"encryption_profile":"unknown"}"#),
        ],
        vec![
            content(),
            Part::Text("size_bytes", "15"),
            Part::Text(
                "encryption",
                r#"{"encryption_profile":"ak.blob.stream_aead.v1","key_ref":"secret"}"#,
            ),
        ],
        vec![
            content(),
            Part::Text("size_bytes", "15"),
            Part::Text("encryption", "null"),
            Part::Text("media_type", "image/png"),
        ],
        vec![
            Part::Content {
                filename: None,
                content_type: Some("image/png"),
                bytes: b"encrypted bytes",
            },
            Part::Text("size_bytes", "15"),
            Part::Text("encryption", scheme),
        ],
        vec![
            content(),
            Part::Text("size_bytes", "15"),
            Part::Text("encryption", "null"),
            Part::Text("purpose", "profile_avatar"),
        ],
    ];
    for parts in invalid {
        let (status, body) = upload(&state, &token, &parts).await;
        assert_eq!(status, 422, "{body}");
        assert_eq!(problem_code(&body), "schema_violation");
        assert!(
            state
                .test_persistence()
                .blobs()
                .snapshot_all()
                .await
                .unwrap()
                .is_empty()
        );
    }
    let (status, body) = upload(
        &state,
        &token,
        &[
            content(),
            Part::Text("size_bytes", "15"),
            Part::Text("encryption", scheme),
        ],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body.as_object().unwrap().len(), 3);
    for field in ["blob_ref", "media_type", "size_bytes"] {
        assert!(body.get(field).is_some(), "missing {field}");
    }
    let blob_ref = body["blob_ref"].as_str().unwrap();
    let stored = state
        .test_persistence()
        .blobs()
        .get(blob_ref)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(stored.encryption).unwrap(),
        serde_json::from_str::<Value>(scheme).unwrap()
    );
    let (status, rejected) = upload(
        &state,
        &token,
        &[
            content(),
            Part::Text("size_bytes", "15"),
            Part::Text("encryption", "null"),
        ],
    )
    .await;
    assert_eq!(status, 409, "{rejected}");
    assert_eq!(problem_code(&rejected), "failed_precondition");
    assert_eq!(
        state
            .test_persistence()
            .blobs()
            .get(blob_ref)
            .await
            .unwrap()
            .unwrap()
            .encryption,
        stored.encryption
    );
    let mut read = TestClient::get(format!("http://server/_arkret/self/blobs/{blob_ref}"))
        .add_header("authorization", format!("Bearer {token}"), true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(read.status_code.unwrap().as_u16(), 200);
    assert_eq!(
        read.take_bytes(None).await.unwrap().as_ref(),
        b"encrypted bytes"
    );
    let mut presign = TestClient::post("http://server/_arkret/self/blobs/presign")
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("content-type", "application/json", true)
        .body(json!({"blob_ref":blob_ref,"purpose":"media_inline"}).to_string())
        .send(&app_from_state(state))
        .await;
    // The upload is Realm-less and is not registered for public distribution.
    assert_eq!(presign.status_code.unwrap().as_u16(), 404);
    let body: Value = presign.take_json().await.unwrap();
    assert_eq!(problem_code(&body), "not_found");
}

enum Part<'a> {
    Text(&'a str, &'a str),
    Content {
        filename: Option<&'a str>,
        content_type: Option<&'a str>,
        bytes: &'a [u8],
    },
}

fn multipart(parts: &[Part<'_>]) -> (String, Vec<u8>) {
    let boundary = "arkret-blob-upload-test";
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        match part {
            Part::Text(name, value) => {
                body.extend_from_slice(
                    format!("Content-Disposition: form-data; name=\"{name}\"\r\n\r\n").as_bytes(),
                );
                body.extend_from_slice(value.as_bytes());
            }
            Part::Content {
                filename,
                content_type,
                bytes,
            } => {
                let disposition = match filename {
                    Some(filename) => format!(
                        "Content-Disposition: form-data; name=\"content\"; filename=\"{filename}\"\r\n"
                    ),
                    None => "Content-Disposition: form-data; name=\"content\"\r\n".to_owned(),
                };
                body.extend_from_slice(disposition.as_bytes());
                if let Some(content_type) = content_type {
                    body.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
                }
                body.extend_from_slice(b"\r\n");
                body.extend_from_slice(bytes);
            }
        }
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

async fn upload(state: &AppState, token: &str, parts: &[Part<'_>]) -> (u16, Value) {
    let (content_type, body) = multipart(parts);
    let mut response = TestClient::post("http://server/_arkret/self/blobs/upload")
        .add_header("idempotency-key", uuid::Uuid::new_v4().to_string(), true)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("content-type", content_type, true)
        .body(body)
        .send(&app_from_state(state.clone()))
        .await;
    let status = response.status_code.unwrap().as_u16();
    (status, response.take_json().await.unwrap_or(Value::Null))
}

#[test]
fn multipart_upload_requires_idempotency_key() {
    run_on_test_runtime("multipart_upload_requires_idempotency_key", || async {
        let state = coland_test_support::app_state(test_config());
        let token = dev_token(state.clone()).await;
        let (content_type, body) = multipart(&[
            Part::Content {
                filename: None,
                content_type: Some("application/octet-stream"),
                bytes: b"x",
            },
            Part::Text("size_bytes", "1"),
            Part::Text("encryption", "null"),
        ]);
        let mut response = TestClient::post("http://server/_arkret/self/blobs/upload")
            .add_header("authorization", format!("Bearer {token}"), true)
            .add_header("content-type", content_type, true)
            .body(body)
            .send(&app_from_state(state.clone()))
            .await;
        assert_eq!(response.status_code, Some(StatusCode::BAD_REQUEST));
        assert_blob_problem(
            response.take_json().await.unwrap(),
            400,
            ErrorCode::InvalidRequest,
            ReasonCode::ParamInvalid,
        );
        assert!(
            state
                .test_persistence()
                .blobs()
                .snapshot_all()
                .await
                .unwrap()
                .is_empty()
        );
    });
}

#[test]
fn canonical_upload_reads_every_member_from_form_parts() {
    run_on_test_runtime(
        "canonical_upload_reads_every_member_from_form_parts",
        canonical_upload_reads_every_member_from_form_parts_body,
    );
}

async fn canonical_upload_reads_every_member_from_form_parts_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;
    let bytes = b"# plaintext long text body";
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
    let size = bytes.len().to_string();

    // The SDK's content part carries no filename; the members ride as parts.
    let (status, outcome) = upload(
        &state,
        &token,
        &[
            Part::Content {
                filename: None,
                content_type: Some("text/markdown"),
                bytes,
            },
            Part::Text("size_bytes", &size),
            Part::Text("encryption", "null"),
            Part::Text("media_type", "text/markdown"),
            Part::Text("content_digest", &digest),
            Part::Text("filename", "../notes v1.md"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{outcome}");
    let expected_blob_ref = {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&Sha256::digest(bytes));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    assert_eq!(outcome["blob_ref"], expected_blob_ref);
    assert_eq!(outcome["size_bytes"], bytes.len());
    assert_eq!(outcome["media_type"], "text/markdown");
    let stored = state
        .test_persistence()
        .blobs()
        .get(outcome["blob_ref"].as_str().unwrap())
        .await
        .unwrap()
        .expect("uploaded blob metadata is stored");
    assert_eq!(stored.filename.as_deref(), Some("notes_v1.md"));
    assert!(stored.encryption.is_none());
    assert!(stored.scope_ref.is_none());

    // Without a `media_type` member the content part's type is the default.
    let other = b"second body";
    let other_size = other.len().to_string();
    let (status, outcome) = upload(
        &state,
        &token,
        &[
            Part::Content {
                filename: Some("blob.bin"),
                content_type: Some("image/png"),
                bytes: other,
            },
            Part::Text("size_bytes", &other_size),
            Part::Text("encryption", "null"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{outcome}");
    assert_eq!(outcome["media_type"], "image/png");
}

#[test]
fn canonical_upload_rejects_bodies_outside_the_closed_schema() {
    run_on_test_runtime(
        "canonical_upload_rejects_bodies_outside_the_closed_schema",
        canonical_upload_rejects_bodies_outside_the_closed_schema_body,
    );
}

async fn canonical_upload_rejects_bodies_outside_the_closed_schema_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;
    let bytes = b"blob bytes";
    let size = bytes.len().to_string();
    let content = || Part::Content {
        filename: None,
        content_type: None,
        bytes,
    };

    let cases: Vec<(&str, Vec<Part<'_>>)> = vec![
        (
            "a member outside the schema",
            vec![
                content(),
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
                Part::Text("encrypted", "true"),
            ],
        ),
        (
            "a repeated member",
            vec![
                content(),
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
                Part::Text("encryption", "null"),
                Part::Text("encryption", "null"),
            ],
        ),
        ("a missing size_bytes", vec![content()]),
        (
            "a missing content part",
            vec![
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
            ],
        ),
        (
            "a non-integer size_bytes",
            vec![
                content(),
                Part::Text("size_bytes", "-1"),
                Part::Text("encryption", "null"),
            ],
        ),
        (
            "retired upload purpose",
            vec![
                content(),
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
                Part::Text("purpose", "message.attachment"),
            ],
        ),
        (
            "a media_type outside its pattern",
            vec![
                content(),
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
                Part::Text("media_type", "text/plain; charset=utf-8"),
            ],
        ),
        (
            "a malformed Realm scope",
            vec![
                content(),
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
                Part::Text("scope_ref", r#"{"kind":"realm","realm_id":"realm-1"}"#),
            ],
        ),
        (
            "a top-level realm_id outside the closed upload schema",
            vec![
                content(),
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
                Part::Text(
                    "realm_id",
                    "ak:realm:AZAySZA7XRDeJ9cO4MqaDWrJD-rqPk6Cudk7CCzsDQz1",
                ),
            ],
        ),
        (
            "a content_digest outside its pattern",
            vec![
                content(),
                Part::Text("size_bytes", &size),
                Part::Text("encryption", "null"),
                Part::Text("content_digest", "sha-256=abc"),
            ],
        ),
    ];
    for (label, parts) in cases {
        let (status, body) = upload(&state, &token, &parts).await;
        assert_eq!(status, 422, "{label}: {body}");
        assert_eq!(problem_code(&body), "schema_violation", "{label}");
    }

    // A body that is not multipart/form-data is no canonical upload at all.
    let mut response = TestClient::post("http://server/_arkret/self/blobs/upload")
        .add_header("idempotency-key", uuid::Uuid::new_v4().to_string(), true)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("content-type", "application/json", true)
        .body(r#"{"size_bytes":10}"#)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(response.status_code.unwrap().as_u16(), 422);
    let body: Value = response.take_json().await.unwrap();
    assert_eq!(problem_code(&body), "schema_violation");
}

#[test]
fn canonical_upload_checks_declared_size_digest_and_realm() {
    run_on_test_runtime(
        "canonical_upload_checks_declared_size_digest_and_realm",
        canonical_upload_checks_declared_size_digest_and_realm_body,
    );
}

async fn canonical_upload_checks_declared_size_digest_and_realm_body() {
    let state = coland_test_support::app_state(test_config());
    let token = dev_token(state.clone()).await;
    let bytes = b"public group info bytes";
    let size = bytes.len().to_string();
    let content = || Part::Content {
        filename: None,
        content_type: Some("application/octet-stream"),
        bytes,
    };

    // The declared digest is checked under its own suite.
    let blake3 = arkret_canonical::digest_with_suite("blake3", bytes).unwrap();
    let (status, outcome) = upload(
        &state,
        &token,
        &[
            content(),
            Part::Text("size_bytes", &size),
            Part::Text("encryption", "null"),
            Part::Text("content_digest", &blake3),
        ],
    )
    .await;
    assert_eq!(status, 200, "{outcome}");
    let expected_blob_ref = {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&Sha256::digest(bytes));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };
    assert_eq!(outcome["blob_ref"], expected_blob_ref);

    let wrong = arkret_canonical::digest_with_suite("sha256", b"other bytes").unwrap();
    let (status, body) = upload(
        &state,
        &token,
        &[
            content(),
            Part::Text("size_bytes", &size),
            Part::Text("encryption", "null"),
            Part::Text("content_digest", &wrong),
        ],
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_blob_problem(
        body,
        status,
        ErrorCode::SchemaViolation,
        ReasonCode::BlobDigestMismatch,
    );

    let (status, body) = upload(
        &state,
        &token,
        &[
            content(),
            Part::Text("size_bytes", "3"),
            Part::Text("encryption", "null"),
        ],
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_blob_problem(
        body,
        status,
        ErrorCode::InvalidRequest,
        ReasonCode::ParamInvalid,
    );

    // A Realm binding requires the uploader to read that Realm.
    let (status, body) = upload(
        &state,
        &token,
        &[
            content(),
            Part::Text("size_bytes", &size),
            Part::Text("encryption", "null"),
            Part::Text(
                "scope_ref",
                r#"{"kind":"realm","realm_id":"ak:realm:AZAySZA7XRDeJ9cO4MqaDWrJD-rqPk6Cudk7CCzsDQz1"}"#,
            ),
        ],
    )
    .await;
    assert_eq!(status, 403, "{body}");
    let denied: Problem = serde_json::from_value(body).expect("valid Arkret problem details");
    assert_eq!(denied.status, status);
    assert_eq!(denied.error_code(), Some(ErrorCode::CapabilityDenied));
}

#[test]
fn blob_get_head_and_range_handle_valid_private_and_corrupt_metadata_contracts() {
    run_on_test_runtime(
        "blob_get_head_and_range_handle_valid_private_and_corrupt_metadata_contracts",
        blob_get_head_and_range_handle_valid_private_and_corrupt_metadata_contracts_body,
    );
}

async fn blob_get_head_and_range_handle_valid_private_and_corrupt_metadata_contracts_body() {
    let payload = b"0123456789abcdef";
    let digest = hex::encode(Sha256::digest(payload));
    let blob_ref = {
        let mut token = [0_u8; 33];
        token[0] = 1;
        token[1..].copy_from_slice(&Sha256::digest(payload));
        arkret_identifiers::encode_digest_token("ak:blob:", token)
    };

    let mut config = test_config();
    config
        .public_blob_refs
        .insert(arkret_identifiers::BlobRef::new(blob_ref.clone()).unwrap());
    let state = coland_test_support::app_state(config);
    let alice_token = dev_token(state.clone()).await;
    let bob_token = dev_token_for_device(
        state.clone(),
        "did:web:bob.example",
        "ak:device:01904100-0000-7000-8000-0000000000b0",
        "Bob Desktop",
    )
    .await;
    let service = app_from_state(state.clone());

    let size = payload.len().to_string();
    let (status, outcome) = upload(
        &state,
        &alice_token,
        &[
            Part::Content {
                filename: None,
                content_type: Some("image/png"),
                bytes: payload,
            },
            Part::Text("size_bytes", &size),
            Part::Text("encryption", "null"),
            Part::Text("filename", "../avatar final.png"),
        ],
    )
    .await;
    assert_eq!(status, 200, "{outcome}");
    assert_eq!(outcome["blob_ref"], blob_ref);

    // Authorized GET (default download disposition), Range (206), and metadata-only HEAD.
    let mut full_get = TestClient::get(format!(
        "http://server/_arkret/self/blobs/{blob_ref}?purpose=profile_avatar"
    ))
    .add_header("authorization", format!("Bearer {alice_token}"), true)
    .send(&service)
    .await;
    assert_eq!(full_get.status_code, Some(StatusCode::OK));
    assert_eq!(full_get.headers()["Content-Type"], "image/png");
    assert_eq!(full_get.headers()["Content-Length"], "16");
    assert_eq!(
        full_get.headers()["Digest"].to_str().unwrap(),
        format!("sha-256={digest}")
    );
    assert_eq!(full_get.headers()["Accept-Ranges"], "bytes");
    assert_eq!(full_get.headers()["Cache-Control"], "private, no-store");
    assert_eq!(full_get.headers()["Referrer-Policy"], "no-referrer");
    assert_eq!(
        full_get.headers()["Content-Disposition"],
        "inline; filename=\"avatar_final.png\""
    );
    assert_eq!(full_get.take_bytes(None).await.unwrap().as_ref(), payload);

    let mut ranged_get = TestClient::get(format!("http://server/_arkret/self/blobs/{blob_ref}"))
        .add_header("authorization", format!("Bearer {alice_token}"), true)
        .add_header("Range", "bytes=4-9", true)
        .send(&service)
        .await;
    assert_eq!(ranged_get.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert_eq!(ranged_get.headers()["Content-Length"], "6");
    assert_eq!(ranged_get.headers()["Content-Range"], "bytes 4-9/16");
    assert_eq!(
        ranged_get.headers()["Content-Disposition"],
        "attachment; filename=\"avatar_final.png\""
    );
    assert_eq!(
        ranged_get.take_bytes(None).await.unwrap().as_ref(),
        &payload[4..=9]
    );

    let head = TestClient::head(format!("http://server/_arkret/self/blobs/{blob_ref}"))
        .add_header("authorization", format!("Bearer {alice_token}"), true)
        .add_header("Range", "bytes=4-9", true)
        .send(&service)
        .await;
    assert_eq!(head.status_code, Some(StatusCode::OK));
    assert!(head.body.is_none());
    assert_eq!(head.headers()["Content-Length"], "16");
    assert!(!head.headers().contains_key("Content-Range"));
    assert_eq!(head.headers()["Content-Type"], "image/png");

    // Presigned GET, Range, and HEAD continue to work for deployment-public blobs.
    let mut presign = TestClient::post("http://server/_arkret/self/blobs/presign")
        .add_header("authorization", format!("Bearer {alice_token}"), true)
        .add_header("content-type", "application/json", true)
        .body(json!({"blob_ref": blob_ref, "purpose": "download"}).to_string())
        .send(&service)
        .await;
    assert_eq!(presign.status_code, Some(StatusCode::OK));
    let presigned: Value = presign.take_json().await.unwrap();
    let presign_url = presigned["url"].as_str().unwrap();

    let issued = url::Url::parse(presign_url).unwrap();
    let parameters: Vec<_> = issued.query_pairs().collect();
    assert_eq!(parameters.len(), 2);
    let bearer = &parameters.iter().find(|(k, _)| k == "presign").unwrap().1;
    let mut token = arkret_canonical::base64url_decode(bearer.as_ref()).unwrap();
    assert_eq!(token.len(), 32);
    assert_eq!(
        arkret_canonical::base64url_encode(&token).as_str(),
        bearer.as_ref()
    );
    token[0] ^= 1;
    let mut changed = issued.clone();
    changed
        .query_pairs_mut()
        .clear()
        .append_pair("purpose", "download")
        .append_pair("presign", &arkret_canonical::base64url_encode(&token));
    for rejected in [
        changed.to_string(),
        format!("{presign_url}&%70resign="),
        format!("{presign_url}&purpose=download"),
        presign_url.replace("purpose=download", "purpose=thumbnail"),
    ] {
        let denied = TestClient::get(rejected).send(&service).await;
        assert_eq!(denied.status_code, Some(StatusCode::NOT_FOUND));
    }
    let mixed = TestClient::get(presign_url)
        .add_header("authorization", format!("Bearer {alice_token}"), true)
        .send(&service)
        .await;
    assert_eq!(mixed.status_code, Some(StatusCode::BAD_REQUEST));

    let mut presigned_get = TestClient::get(presign_url)
        .add_header("Range", "bytes=0-3", true)
        .send(&service)
        .await;
    assert_eq!(presigned_get.status_code, Some(StatusCode::PARTIAL_CONTENT));
    assert_eq!(presigned_get.headers()["Content-Range"], "bytes 0-3/16");
    assert_eq!(
        presigned_get.take_bytes(None).await.unwrap().as_ref(),
        &payload[0..=3]
    );

    let presigned_head = TestClient::head(presign_url).send(&service).await;
    assert_eq!(presigned_head.status_code, Some(StatusCode::OK));
    assert!(presigned_head.body.is_none());
    assert_eq!(presigned_head.headers()["Content-Length"], "16");

    // Private object visibility: another user gets indistinguishable 404 not_found.
    for method in ["GET", "HEAD"] {
        let mut denied = match method {
            "HEAD" => TestClient::head(format!("http://server/_arkret/self/blobs/{blob_ref}")),
            _ => TestClient::get(format!("http://server/_arkret/self/blobs/{blob_ref}")),
        }
        .add_header("authorization", format!("Bearer {bob_token}"), true)
        .send(&service)
        .await;
        assert_eq!(denied.status_code, Some(StatusCode::NOT_FOUND));
        if method == "HEAD" {
            assert!(denied.body.is_none());
            assert!(!denied.headers().contains_key("Content-Type"));
        } else {
            let body: Value = denied.take_json().await.unwrap();
            assert_eq!(problem_code(&body), "not_found");
        }
    }

    // Corrupt persisted metadata fixtures: unauthorized users still get 404 not_found,
    // while authorized GET / Range / HEAD return bounded 500 internal_error (or 400 for bad Range)
    // with no leaked representation headers and no HEAD body.
    let original = state
        .test_persistence()
        .blobs()
        .get(&blob_ref)
        .await
        .unwrap()
        .unwrap();

    let mut bad_media = original.clone();
    bad_media.media_type = "text/plain\r\nX-Evil: 1".to_owned();

    let mut empty_media = original.clone();
    empty_media.media_type = String::new();

    let mut bad_sha = original.clone();
    bad_sha.sha256 = "not\r\nhex".to_owned();

    let mut bad_size = original.clone();
    bad_size.size_bytes = -1;

    for corrupt in [bad_media, empty_media, bad_sha, bad_size] {
        state
            .test_persistence()
            .blobs()
            .put(&blob_ref, &corrupt)
            .await
            .unwrap();

        let mut bob_denied =
            TestClient::get(format!("http://server/_arkret/self/blobs/{blob_ref}"))
                .add_header("authorization", format!("Bearer {bob_token}"), true)
                .send(&service)
                .await;
        assert_eq!(bob_denied.status_code, Some(StatusCode::NOT_FOUND));
        let bob_body: Value = bob_denied.take_json().await.unwrap();
        assert_eq!(problem_code(&bob_body), "not_found");

        for (method, range) in [("GET", None), ("GET", Some("bytes=0-3")), ("HEAD", None)] {
            let mut req = match method {
                "HEAD" => TestClient::head(format!("http://server/_arkret/self/blobs/{blob_ref}")),
                _ => TestClient::get(format!("http://server/_arkret/self/blobs/{blob_ref}")),
            }
            .add_header("authorization", format!("Bearer {alice_token}"), true);
            if let Some(range) = range {
                req = req.add_header("Range", range, true);
            }
            let mut response = req.send(&service).await;
            assert_eq!(
                response.status_code,
                Some(StatusCode::INTERNAL_SERVER_ERROR)
            );
            for header in [
                "digest",
                "content-range",
                "content-disposition",
                "accept-ranges",
                "cache-control",
                "referrer-policy",
            ] {
                assert!(!response.headers().contains_key(header), "{header}");
            }
            if method == "HEAD" {
                assert!(response.body.is_none());
                assert!(!response.headers().contains_key("content-type"));
                assert!(!response.headers().contains_key("content-length"));
            } else {
                let body: Value = response.take_json().await.unwrap();
                assert_eq!(problem_code(&body), "internal_error");
            }
        }
    }

    // Invalid Range returns invalid_request with param_invalid and no blob headers.
    state
        .test_persistence()
        .blobs()
        .put(&blob_ref, &original)
        .await
        .unwrap();
    let mut bad_range = TestClient::get(format!("http://server/_arkret/self/blobs/{blob_ref}"))
        .add_header("authorization", format!("Bearer {alice_token}"), true)
        .add_header("Range", "bytes=100-200", true)
        .send(&service)
        .await;
    assert_eq!(bad_range.status_code, Some(StatusCode::BAD_REQUEST));
    for header in [
        "digest",
        "content-range",
        "content-disposition",
        "accept-ranges",
        "cache-control",
        "referrer-policy",
    ] {
        assert!(!bad_range.headers().contains_key(header), "{header}");
    }
    assert_blob_problem(
        bad_range.take_json().await.unwrap(),
        400,
        ErrorCode::InvalidRequest,
        ReasonCode::ParamInvalid,
    );
}

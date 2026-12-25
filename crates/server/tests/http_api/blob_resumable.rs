//! Integration tests — resumable (tus 1.0.0) blob upload binding.
//!
//! Spec: crypto-media/media-and-blob.md §2.1. Covers the OPTIONS probe,
//! the chunked create → PATCH → HEAD → final PATCH sequence (asserting the
//! content-addressing invariant against the canonical single-shot
//! upload), offset conflicts, receipt recovery, version negotiation
//! and cross-actor isolation.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use serde_json::json;

use super::common::*;

// Fixed identities and idempotency keys must not recover staged bytes left
// by an earlier run against a different database lease.
fn tus_state() -> (tempfile::TempDir, AppState) {
    let directory = tempfile::tempdir().unwrap();
    let mut config = test_config();
    config.resumable_upload_dir = directory.path().to_owned();
    (directory, coland_test_support::app_state(config))
}

fn b64(value: &str) -> String {
    BASE64_STANDARD.encode(value.as_bytes())
}

#[test]
fn tus_requires_and_freezes_storage_encryption_until_finalize() {
    run_on_test_runtime(
        "tus_requires_and_freezes_storage_encryption_until_finalize",
        tus_requires_and_freezes_storage_encryption_until_finalize_body,
    );
}

async fn tus_requires_and_freezes_storage_encryption_until_finalize_body() {
    let (_directory, state) = tus_state();
    let token = dev_token(state.clone()).await;
    for metadata in [
        None,
        Some(format!("purpose {}", b64("file_transfer"))),
        Some(format!("encryption {}", b64("{}"))),
        Some(format!(
            "encryption {}",
            b64(r#"{"encryption_profile":"unknown"}"#)
        )),
        Some(format!(
            "encryption {}",
            b64(r#"{"encryption_profile":"ak.blob.stream_aead.v1","key_ref":"secret"}"#)
        )),
        Some(format!(
            "encryption {},filename {}",
            b64("null"),
            b64("private.txt")
        )),
    ] {
        let mut request = TestClient::post("http://server/_arkret/self/blob/resumable")
            .add_header("authorization", format!("Bearer {token}"), true)
            .add_header("idempotency-key", "storage-classification-1", true)
            .add_header("tus-resumable", "1.0.0", true)
            .add_header("upload-length", "15", true);
        if let Some(metadata) = metadata {
            request = request.add_header("upload-metadata", metadata, true);
        }
        let response = request.send(&app_from_state(state.clone())).await;
        assert_eq!(response.status_code.unwrap().as_u16(), 422);
    }
    let scheme = r#"{"encryption_profile":"ak.blob.stream_aead.v1"}"#;
    let create = TestClient::post("http://server/_arkret/self/blob/resumable")
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("idempotency-key", "storage-classification-2", true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("upload-length", "15", true)
        .add_header(
            "upload-metadata",
            format!("encryption {}", b64(scheme)),
            true,
        )
        .add_header("content-type", "application/offset+octet-stream", true)
        .body(b"encrypted bytes".to_vec())
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(create.status_code.unwrap().as_u16(), 201);
    let location = create.headers.get("location").unwrap().to_str().unwrap();
    let url = location.to_owned();
    let override_attempt = TestClient::patch(&url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("upload-offset", "15", true)
        .add_header("content-type", "application/offset+octet-stream", true)
        .add_header(
            "upload-metadata",
            format!("encryption {}", b64("null")),
            true,
        )
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(override_attempt.status_code.unwrap().as_u16(), 422);
    let outcome = tus_result(&create);
    let blob = state
        .test_persistence()
        .blobs()
        .get(outcome["blob_ref"].as_str().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        serde_json::to_value(blob.encryption).unwrap(),
        serde_json::from_str::<Value>(scheme).unwrap()
    );
    let mut retry = TestClient::post("http://server/_arkret/self/blob/resumable")
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("idempotency-key", "storage-classification-3", true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("upload-length", "15", true)
        .add_header(
            "upload-metadata",
            format!("encryption {}", b64("null")),
            true,
        )
        .add_header("content-type", "application/offset+octet-stream", true)
        .body(b"encrypted bytes".to_vec())
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(retry.status_code.unwrap().as_u16(), 409);
    assert!(retry.headers.get("arkret-blob-result").is_none());
    let rejected: Value = retry.take_json().await.unwrap();
    assert_eq!(problem_code(&rejected), "failed_precondition");
    assert_eq!(
        state
            .test_persistence()
            .blobs()
            .get(outcome["blob_ref"].as_str().unwrap())
            .await
            .unwrap()
            .unwrap()
            .encryption,
        blob.encryption
    );
    let mut presign = TestClient::post("http://server/_arkret/self/blobs/presign")
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("content-type", "application/json", true)
        .body(json!({"blob_ref":outcome["blob_ref"],"purpose":"media_inline"}).to_string())
        .send(&app_from_state(state))
        .await;
    // The upload is Realm-less and is not registered for public distribution.
    assert_eq!(presign.status_code.unwrap().as_u16(), 404);
    let denied: Value = presign.take_json().await.unwrap();
    assert_eq!(problem_code(&denied), "not_found");
}

#[test]
fn tus_options_probe_advertises_capabilities_without_auth() {
    run_on_test_runtime(
        "tus_options_probe_advertises_capabilities_without_auth",
        tus_options_probe_advertises_capabilities_without_auth_body,
    );
}

async fn tus_options_probe_advertises_capabilities_without_auth_body() {
    let (_directory, state) = tus_state();
    let response = TestClient::options("http://server/_arkret/self/blob/resumable")
        .send(&app_from_state(state))
        .await;
    assert_eq!(response.status_code.unwrap().as_u16(), 204);
    let headers = &response.headers;
    assert_eq!(headers.get("tus-resumable").unwrap(), "1.0.0");
    assert_eq!(headers.get("tus-version").unwrap(), "1.0.0");
    let extensions = headers.get("tus-extension").unwrap().to_str().unwrap();
    assert!(extensions.contains("creation"));
    assert!(extensions.contains("creation-with-upload"));
    assert!(extensions.contains("termination"));
    assert!(extensions.contains("expiration"));
    assert_eq!(
        headers.get("tus-max-size").unwrap().to_str().unwrap(),
        (10 * 1024 * 1024).to_string()
    );
}

#[test]
fn tus_create_requires_supported_version_and_auth() {
    run_on_test_runtime(
        "tus_create_requires_supported_version_and_auth",
        tus_create_requires_supported_version_and_auth_body,
    );
}

async fn tus_create_requires_supported_version_and_auth_body() {
    let (_directory, state) = tus_state();
    let token = dev_token(state.clone()).await;

    // No bearer — 401 before any tus processing.
    let unauthenticated = TestClient::post("http://server/_arkret/self/blob/resumable")
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("upload-length", "4", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(unauthenticated.status_code.unwrap().as_u16(), 401);

    // Wrong protocol version — 412 + Tus-Version per tus core.
    let wrong_version = TestClient::post("http://server/_arkret/self/blob/resumable")
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("idempotency-key", "storage-classification-4", true)
        .add_header("tus-resumable", "0.2.2", true)
        .add_header("upload-length", "4", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(wrong_version.status_code.unwrap().as_u16(), 412);
    assert_eq!(wrong_version.headers.get("tus-version").unwrap(), "1.0.0");
}

#[test]
fn resumable_chunked_upload_matches_canonical_blob_ref() {
    run_on_test_runtime(
        "resumable_chunked_upload_matches_canonical_blob_ref",
        resumable_chunked_upload_matches_canonical_blob_ref_body,
    );
}

async fn resumable_chunked_upload_matches_canonical_blob_ref_body() {
    let (_directory, state) = tus_state();
    let token = dev_token(state.clone()).await;

    let payload = b"resumable-file-transfer-ciphertext-bytes".to_vec();
    let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(&payload)));
    let (head, tail) = payload.split_at(16);

    // Create the upload resource with `blob_upload_request_body` metadata.
    let metadata = format!(
        "encryption {},content_digest {}",
        b64("null"),
        b64(&expected_digest)
    );
    let create = TestClient::post("http://server/_arkret/self/blob/resumable")
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("idempotency-key", "storage-classification-5", true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("upload-length", payload.len().to_string(), true)
        .add_header("upload-metadata", metadata, true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(create.status_code.unwrap().as_u16(), 201);
    assert_eq!(create.headers.get("tus-resumable").unwrap(), "1.0.0");
    assert!(create.headers.get("upload-expires").is_some());
    let location = create
        .headers
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(location.starts_with("https://server.test/_arkret/self/blob/resumable/"));
    let upload_url = location;

    // First chunk at offset 0.
    let patch1 = TestClient::patch(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("content-type", "application/offset+octet-stream", true)
        .add_header("upload-offset", "0", true)
        .body(head.to_vec())
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(patch1.status_code.unwrap().as_u16(), 204);
    assert_eq!(
        patch1
            .headers
            .get("upload-offset")
            .unwrap()
            .to_str()
            .unwrap(),
        head.len().to_string()
    );

    // Interrupted-client resume: HEAD reports the committed offset.
    let probe = TestClient::head(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(probe.status_code.unwrap().as_u16(), 200);
    assert_eq!(
        probe
            .headers
            .get("upload-offset")
            .unwrap()
            .to_str()
            .unwrap(),
        head.len().to_string()
    );
    assert_eq!(
        probe
            .headers
            .get("upload-length")
            .unwrap()
            .to_str()
            .unwrap(),
        payload.len().to_string()
    );
    assert_eq!(probe.headers.get("cache-control").unwrap(), "no-store");

    // Stale offset answers 409 so the client re-syncs.
    let stale = TestClient::patch(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("content-type", "application/offset+octet-stream", true)
        .add_header("upload-offset", "0", true)
        .body(tail.to_vec())
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(stale.status_code.unwrap().as_u16(), 409);
    assert!(stale.headers.get("arkret-blob-result").is_none());

    assert!(probe.headers.get("arkret-blob-result").is_none());

    // Remaining chunk at the committed offset.
    let patch2 = TestClient::patch(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("content-type", "application/offset+octet-stream", true)
        .add_header("upload-offset", head.len().to_string(), true)
        .body(tail.to_vec())
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(patch2.status_code.unwrap().as_u16(), 204);

    let outcome = tus_result(&patch2);
    let mut duplicate = TestClient::patch(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("content-type", "application/offset+octet-stream", true)
        .add_header("upload-offset", head.len().to_string(), true)
        .body(tail.to_vec())
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(duplicate.status_code.unwrap().as_u16(), 409);
    assert!(duplicate.headers.get("arkret-blob-result").is_none());
    let problem: Value = duplicate.take_json().await.unwrap();
    assert_eq!(problem_code(&problem), "failed_precondition");
    let deletion = TestClient::delete(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(deletion.status_code.unwrap().as_u16(), 409);
    let recovered = TestClient::head(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(recovered.status_code.unwrap().as_u16(), 200);
    assert_eq!(
        recovered.headers.get("upload-offset").unwrap(),
        payload.len().to_string().as_str()
    );
    assert_eq!(
        recovered.headers.get("arkret-blob-result"),
        patch2.headers.get("arkret-blob-result")
    );
    let expected_blob_ref = arkret_identifiers::encode_digest_token(
        "ak:blob:",
        arkret_identifiers::DigestAlgorithm::Sha256,
        Sha256::digest(&payload).as_slice(),
    )
    .unwrap();
    assert_eq!(outcome["blob_ref"], expected_blob_ref);
    assert_eq!(outcome["media_type"], "application/octet-stream");
    assert_eq!(outcome["size_bytes"], payload.len());
    assert_eq!(outcome.as_object().unwrap().len(), 3);
    for field in ["blob_ref", "media_type", "size_bytes"] {
        assert!(outcome.get(field).is_some(), "missing {field}");
    }
    let stored_resumable_blob = state
        .test_persistence()
        .blobs()
        .get(outcome["blob_ref"].as_str().unwrap())
        .await
        .unwrap()
        .expect("finalized resumable blob metadata is stored");
    // The creation-time null classification is retained through finalize.
    assert!(stored_resumable_blob.encryption.is_none());
    assert!(stored_resumable_blob.filename.is_none());

    // Content-addressing invariant (spec §2.1): the resumable path MUST
    // produce the same blob_ref the canonical single-shot upload yields
    // for the same bytes.
    let (canonical_content_type, canonical_body) =
        multipart_blob_upload_body(&payload, "application/octet-stream");
    let canonical: Value = TestClient::post("http://server/_arkret/self/blobs/upload")
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("idempotency-key", "storage-classification-6", true)
        .add_header("content-type", canonical_content_type, true)
        .body(canonical_body)
        .send(&app_from_state(state.clone()))
        .await
        .take_json()
        .await
        .unwrap();
    assert_eq!(outcome["blob_ref"], canonical["blob_ref"]);
    assert_eq!(outcome["size_bytes"], canonical["size_bytes"]);

    // A separate multipart request does not invalidate the original tus receipt.
    let after = TestClient::head(&upload_url)
        .add_header("authorization", format!("Bearer {token}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(after.status_code.unwrap().as_u16(), 200);
    assert_eq!(tus_result(&after), outcome);
}

#[test]
fn resumable_upload_is_actor_scoped_and_terminable() {
    run_on_test_runtime(
        "resumable_upload_is_actor_scoped_and_terminable",
        resumable_upload_is_actor_scoped_and_terminable_body,
    );
}

async fn resumable_upload_is_actor_scoped_and_terminable_body() {
    let (_directory, state) = tus_state();
    let alice = dev_token(state.clone()).await;
    let bob = dev_token_for_device(
        state.clone(),
        "did:web:bob.example",
        "ak:device:01904100-0000-7000-8000-b0b000000001",
        "Bob Laptop",
    )
    .await;

    let create = TestClient::post("http://server/_arkret/self/blob/resumable")
        .add_header("authorization", format!("Bearer {alice}"), true)
        .add_header("idempotency-key", "storage-classification-7", true)
        .add_header("tus-resumable", "1.0.0", true)
        .add_header("upload-length", "8", true)
        .add_header(
            "upload-metadata",
            format!("encryption {}", b64("null")),
            true,
        )
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(create.status_code.unwrap().as_u16(), 201);
    let location = create
        .headers
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let upload_url = location;

    // Foreign actor sees 404 — indistinguishable from a missing resource.
    let foreign = TestClient::head(&upload_url)
        .add_header("authorization", format!("Bearer {bob}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(foreign.status_code.unwrap().as_u16(), 404);

    // Owner terminates; the resource is gone afterwards.
    let terminate = TestClient::delete(&upload_url)
        .add_header("authorization", format!("Bearer {alice}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(terminate.status_code.unwrap().as_u16(), 204);
    let after = TestClient::head(&upload_url)
        .add_header("authorization", format!("Bearer {alice}"), true)
        .add_header("tus-resumable", "1.0.0", true)
        .send(&app_from_state(state.clone()))
        .await;
    assert_eq!(after.status_code.unwrap().as_u16(), 404);
}

#[test]
fn describe_advertises_tus_binding_and_limits() {
    run_on_test_runtime(
        "describe_advertises_tus_binding_and_limits",
        describe_advertises_tus_binding_and_limits_body,
    );
}

async fn describe_advertises_tus_binding_and_limits_body() {
    let (_directory, state) = tus_state();
    let app = app_from_state(state);
    let describe: Value = TestClient::get("http://server/_arkret/describe?service_kind=station")
        .send(&app)
        .await
        .take_json()
        .await
        .unwrap();
    assert!(
        describe["supported_features"]
            .as_array()
            .unwrap()
            .contains(&Value::String(
                "ak.feature.blob.resumable_upload.tus.v1".to_owned()
            ))
    );
    let tus_binding = describe["transport_bindings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|binding| binding["kind"] == "tus")
        .expect("tus binding advertised");
    assert_eq!(
        tus_binding["base_url"],
        "https://server.test/_arkret/self/blob/resumable"
    );
    assert!(tus_binding.get("operations").is_none());
    assert!(tus_binding["extension_profile_required"].is_null());
    assert_eq!(tus_binding["tus_version"], serde_json::json!(["1.0.0"]));
    let probe = TestClient::options("http://server/_arkret/self/blob/resumable")
        .send(&app)
        .await;
    assert_eq!(probe.status_code.unwrap().as_u16(), 204);
    for (field, header) in [
        ("tus_version", "tus-version"),
        ("tus_extensions", "tus-extension"),
    ] {
        let mut declared: Vec<&str> = tus_binding[field]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry.as_str().unwrap())
            .collect();
        let mut served: Vec<&str> = probe.headers[header]
            .to_str()
            .unwrap()
            .split(',')
            .map(str::trim)
            .collect();
        declared.sort_unstable();
        served.sort_unstable();
        assert_eq!(declared, served, "{field}");
    }
    assert_eq!(
        describe["limits"]["resumable_upload_incomplete_ttl_ms"],
        86_400_000
    );
    assert_eq!(
        describe["limits"]["resumable_upload_max_bytes"],
        10 * 1024 * 1024
    );
}

fn tus_result(response: &salvo::Response) -> Value {
    let header = response
        .headers
        .get("arkret-blob-result")
        .unwrap()
        .to_str()
        .unwrap();
    let bytes = arkret_canonical::base64url_decode(header).unwrap();
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        arkret_canonical::canonical_json_bytes(&value).unwrap(),
        bytes
    );
    value
}

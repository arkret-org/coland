//! The upload is a Service request, never a session or managed-device request.
use arkret_models_collaboration::objects::blob::BlobUploadResponseBody;
use arkret_models_collaboration::objects::capture_blob::CaptureBlobArtifact;
use arkret_signatures::http_signature::{
    self as sdk, HttpSignatureScenario, SignatureVerificationPolicy,
};
use arkret_wire::{DidCoreId, StreamCommitId};
use coland_storage::{CaptureAttempt, CaptureIntent, PersistenceError};
use futures_util::StreamExt;
use salvo::http::StatusCode;
use salvo::prelude::*;

use super::{blob, render_error};
use crate::http_signature;
use crate::routing::federation::signature;
use crate::state::AppState;

type Failure = (StatusCode, &'static str, Option<&'static str>);
const BAD: Failure = (StatusCode::UNPROCESSABLE_ENTITY, "schema_violation", None);
const AUTH: Failure = (
    StatusCode::UNAUTHORIZED,
    "signature_invalid",
    Some(arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID),
);
const DENIED: Failure = (
    StatusCode::FORBIDDEN,
    "capability_denied",
    Some(arkret_wire::ReasonCode::MEDIA_PERMISSION_DENIED),
);
const LIMIT: Failure = (
    StatusCode::FORBIDDEN,
    "quota_exceeded",
    Some(arkret_wire::ReasonCode::BLOB_QUOTA_EXCEEDED),
);
const MISMATCH: Failure = (
    StatusCode::UNPROCESSABLE_ENTITY,
    "schema_violation",
    Some(arkret_wire::ReasonCode::BLOB_DIGEST_MISMATCH),
);
const ENVELOPE: usize = 64 * 1024;
fn persistence(e: PersistenceError) -> Failure {
    match e {
        PersistenceError::Conflict(s) if s.starts_with("duplicate_conflict:") => {
            (StatusCode::CONFLICT, "duplicate_conflict", None)
        }
        PersistenceError::Conflict(s) if s.starts_with("blob_quota_exceeded:") => LIMIT,
        PersistenceError::Conflict(s) if s.starts_with("blob_digest_mismatch:") => MISMATCH,
        PersistenceError::Conflict(s) if s.starts_with("media_permission_denied:") => DENIED,
        PersistenceError::Database(_) | PersistenceError::Internal(_) => {
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", None)
        }
        PersistenceError::SchemaViolation(_) => BAD,
        PersistenceError::Conflict(s) if s.starts_with("stale_authority:") => DENIED,
        _ => (StatusCode::CONFLICT, "failed_precondition", None),
    }
}
fn header<'a>(req: &'a Request, name: &str) -> Result<&'a str, Failure> {
    let mut values = req.headers().get_all(name).iter();
    let v = values.next().ok_or(AUTH)?.to_str().map_err(|_| AUTH)?;
    if values.next().is_some() || v.trim() != v || v.is_empty() {
        return Err(AUTH);
    }
    Ok(v)
}

struct Signed {
    source: DidCoreId,
    key: String,
    signature: sdk::SignatureInput,
    target: String,
    authority: String,
    policy: SignatureVerificationPolicy,
    verifying_key: ed25519_dalek::VerifyingKey,
}

async fn authenticate(state: &AppState, req: &Request) -> Result<Signed, Failure> {
    if req.uri().query().is_some()
        || [
            "authorization",
            "dpop",
            "arkret-managed-device",
            "arkret-realm-actor-control",
            "content-encoding",
            "tus-resumable",
        ]
        .iter()
        .any(|k| req.headers().contains_key(*k))
    {
        return Err(AUTH);
    }
    let source = DidCoreId::new(header(req, "source-service-id")?).map_err(|_| AUTH)?;
    if header(req, "destination-service-id")? != state.service_id()
        || source == state.service_core_id()
        || crate::security::federation_origin_denied(source.as_str())
    {
        return Err(DENIED);
    }
    let target = signature::signature_target_uri(req, state);
    let authority = signature::signature_authority(req, state);
    signature::validate_destination_authority(state, &authority).map_err(|_| AUTH)?;
    let path = arkret_wire::ServiceOperationId::EdgeCaptureBlobCommandUploadV1
        .descriptor()
        .http_path;
    if target != format!("https://{authority}{path}")
        || !state.config().public_base_url.starts_with("https://")
    {
        return Err(AUTH);
    }
    let mut conditional = vec!["content-digest", "idempotency-key"];
    let local = state.config().trust_domain.as_str().to_owned();
    let domain = if req.headers().contains_key("source-trust-domain")
        || req.headers().contains_key("destination-trust-domain")
    {
        let remote = header(req, "source-trust-domain")?;
        if remote == local || header(req, "destination-trust-domain")? != local {
            return Err(AUTH);
        }
        conditional.extend(["source-trust-domain", "destination-trust-domain"]);
        remote.to_owned()
    } else {
        local
    };
    let domain = arkret_wire::TrustDomainId::new(domain).map_err(|_| AUTH)?;
    let key = header(req, "idempotency-key")?.to_owned();
    if key.len() > 512 {
        return Err(BAD);
    }
    let input = sdk::parse_signature_input(header(req, "signature-input")?).map_err(|_| AUTH)?;
    if input.algorithm != "ed25519" {
        return Err(AUTH);
    }
    signature::validate_signature_input(&input, source.as_str(), "capture").map_err(|_| AUTH)?;
    let policy = SignatureVerificationPolicy::for_scenario(
        HttpSignatureScenario::ServiceToServiceV1,
        &conditional,
    )
    .map_err(|_| AUTH)?;
    let digest = header(req, "content-digest")?;
    let received = arkret_canonical::Timestamp::now();
    let created = arkret_canonical::Timestamp::from_parts(input.created, 0).ok_or(AUTH)?;
    if !arkret_wire::ProtocolTimeToleranceScenario::MediaInteraction.accepts_at(
        created,
        arkret_canonical::Timestamp::from_parts(received.as_second(), 0).ok_or(AUTH)?,
    ) {
        return Err(AUTH);
    }
    policy
        .validate(&input, Some(digest), received.as_second())
        .map_err(|_| AUTH)?;
    let parts = sdk::SignedRequestParts {
        method: req.method().to_string(),
        target_uri: target.clone(),
        authority: authority.clone(),
        path: path.into(),
        headers: req
            .headers()
            .iter()
            .map(|(k, v)| Ok((k.to_string(), v.to_str().map_err(|_| AUTH)?.to_owned())))
            .collect::<Result<_, Failure>>()?,
        body_digest: Some(digest.into()),
    };
    let canonical = sdk::canonical_message(&parts, &input).map_err(|_| AUTH)?;
    let bytes =
        sdk::parse_signature_header(header(req, "signature")?, &input.label).map_err(|_| AUTH)?;
    let verifying_key =
        signature::verifying_key_for_service_id(state, source.as_str(), &input.key_id, false)
            .await
            .map_err(|_| AUTH)?;
    let did = arkret_identity::verification_method_did(&input.key_id).map_err(|_| AUTH)?;
    let method = arkret_wire::DidUrl::new(input.key_id.clone()).map_err(|_| AUTH)?;
    crate::test_material_admission::enforce_ed25519_admission(
        &verifying_key,
        &did,
        &method,
        Some(&domain),
    )
    .map_err(|_| AUTH)?;
    sdk::verify_signature(
        &canonical,
        &arkret_canonical::base64_standard_encode(bytes),
        &verifying_key,
    )
    .map_err(|_| AUTH)?;
    http_signature::claim_transport_nonce(state, source.as_str(), &input)
        .await
        .map_err(|_| AUTH)?;
    Ok(Signed {
        source,
        key,
        signature: input,
        target,
        authority,
        policy,
        verifying_key,
    })
}

fn field_ok(field: &multra::Field<'_>, name: &str, mime: &str) -> bool {
    field.name() == Some(name)
        && field.file_name().is_none()
        && field
            .content_type()
            .is_some_and(|m| m.essence_str() == mime)
        && field.headers().len() == 2
}
async fn metadata(
    raw: bytes::Bytes,
    boundary: &str,
) -> Result<(CaptureBlobArtifact, StreamCommitId), Failure> {
    let stream = futures_util::stream::once(async move { Ok::<_, std::io::Error>(raw) });
    let mut parts = multra::Multipart::new(stream, boundary);
    let a = parts.next_field().await.map_err(|_| BAD)?.ok_or(BAD)?;
    if !field_ok(&a, "artifact", "application/json") {
        return Err(BAD);
    }
    let data = a.bytes().await.map_err(|_| BAD)?;
    let json =
        arkret_canonical::canonical::parse_json_rejecting_duplicate_keys(&data).map_err(|_| BAD)?;
    let artifact = serde_json::from_value(json).map_err(|_| BAD)?;
    let stop = parts.next_field().await.map_err(|_| BAD)?.ok_or(BAD)?;
    if !field_ok(&stop, "stopped_state_commit_id", "text/plain") {
        return Err(BAD);
    }
    let stop = stop.bytes().await.map_err(|_| BAD)?;
    let stop =
        StreamCommitId::new(std::str::from_utf8(&stop).map_err(|_| BAD)?).map_err(|_| BAD)?;
    let content = parts.next_field().await.map_err(|_| BAD)?.ok_or(BAD)?;
    if !field_ok(&content, "content", "application/octet-stream") {
        return Err(BAD);
    }
    Ok((artifact, stop))
}

async fn receive(state: &AppState, req: &mut Request) -> Result<BlobUploadResponseBody, Failure> {
    if !state.config().capture_blob_upload || state.storage_mode() != "postgres" {
        return Err(DENIED);
    }
    let auth = authenticate(state, req).await?;
    let media = header(req, "content-type")?;
    if !media
        .split(';')
        .next()
        .is_some_and(|s| s.trim().eq_ignore_ascii_case("multipart/form-data"))
    {
        return Err(BAD);
    }
    let boundary = multra::parse_boundary(media).map_err(|_| BAD)?;
    if boundary.is_empty() || boundary.len() > 70 {
        return Err(BAD);
    }
    let marker = format!("\r\n--{boundary}\r\n");
    let mut body = req.take_body_for_forwarding().map_err(|_| BAD)?;
    let mut raw = Vec::new();
    let mut cursor = 0;
    let mut fields = 0;
    // Read the first two fields only. Allow one network frame of read-ahead.
    let offset = loop {
        let chunk = body
            .next()
            .await
            .ok_or(BAD)?
            .map_err(|_| BAD)?
            .into_data()
            .map_err(|_| BAD)?;
        if raw.len() + chunk.len() > ENVELOPE + blob::MAX_BLOB_UPLOAD_BYTES {
            return Err(LIMIT);
        }
        raw.extend_from_slice(&chunk);
        let prefix = &raw[..raw.len().min(ENVELOPE)];
        while fields < 2 && cursor + marker.len() <= prefix.len() {
            if prefix[cursor..].starts_with(marker.as_bytes()) {
                cursor += marker.len();
                fields += 1;
            } else {
                cursor += 1;
            }
        }
        if fields == 2 {
            while cursor + 4 <= prefix.len() && !prefix[cursor..].starts_with(b"\r\n\r\n") {
                cursor += 1;
            }
            if cursor + 4 <= prefix.len() {
                break cursor + 4;
            }
        }
        if raw.len() >= ENVELOPE {
            return Err(BAD);
        }
    };
    if !raw.starts_with(format!("--{boundary}\r\n").as_bytes()) {
        return Err(BAD);
    }
    let (artifact, stop) =
        metadata(bytes::Bytes::copy_from_slice(&raw[..offset]), &boundary).await?;
    let (reference, size) = artifact.commitment();
    if size > blob::MAX_BLOB_UPLOAD_BYTES as u64 {
        return Err(LIMIT);
    }
    let governor = state.service_core_id();
    let did = state.service_did();
    let intent = CaptureIntent {
        artifact: &artifact,
        stop: &stop,
        source: &auth.source,
        governor: &governor,
        governor_did: did.as_str(),
        key: &auth.key,
        quota: blob::MAX_BLOB_REALM_BYTES as i64,
    };
    let store = state.persistence().capture_uploads();
    let attempt = store.reserve_capture(&intent).await.map_err(persistence)?;
    let outcome = async {
        let end = offset + size as usize;
        let suffix = format!("\r\n--{boundary}--");
        let max = end + suffix.len() + 2;
        while let Some(frame) = body.next().await {
            let chunk = frame.map_err(|_| BAD)?.into_data().map_err(|_| BAD)?;
            if raw.len() + chunk.len() > max {
                return Err(MISMATCH);
            }
            raw.extend_from_slice(&chunk);
        }
        let tail = raw.get(end..).ok_or(MISMATCH)?;
        if tail.strip_suffix(b"\r\n").unwrap_or(tail) != suffix.as_bytes() {
            return Err(MISMATCH);
        }
        let content = &raw[offset..end];
        if content
            .windows(marker.len())
            .any(|w| w == marker.as_bytes())
        {
            return Err(BAD);
        }
        let key = signature::verifying_key_for_service_id(
            state,
            auth.source.as_str(),
            &auth.signature.key_id,
            false,
        )
        .await
        .map_err(|_| AUTH)?;
        if key != auth.verifying_key {
            return Err(AUTH);
        }
        http_signature::verify_signed_http_request(
            req,
            &auth.target,
            &auth.authority,
            &raw,
            &key,
            &auth.policy,
        )
        .map_err(|_| AUTH)?;
        store
            .finish_capture(&intent, attempt, content)
            .await
            .map_err(persistence)?;
        Ok(BlobUploadResponseBody {
            blob_ref: reference.clone(),
            size_bytes: size,
            media_type: Some("application/octet-stream".into()),
        })
    }
    .await;
    if outcome.is_err()
        && let CaptureAttempt::Reserved(token) = attempt
    {
        store.cancel_capture(token).await.map_err(persistence)?;
    }
    outcome
}

#[handler]
pub(in crate::routing) async fn upload(depot: &mut Depot, req: &mut Request, res: &mut Response) {
    let state = depot.get_typed::<AppState>().expect("state injected");
    match tokio::time::timeout(std::time::Duration::from_secs(120), receive(state, req)).await {
        Ok(Ok(response)) => res.render(Json(response)),
        Ok(Err((status, code, Some(reason_code)))) => {
            crate::error::render_error_with_reason_code(
                res,
                status,
                code,
                "Capture upload rejected",
                reason_code,
                None,
            )
        }
        Ok(Err((status, code, None))) => render_error(res, status, code, "Capture upload rejected"),
        Err(_) => render_error(
            res,
            StatusCode::CONFLICT,
            "failed_precondition",
            "Capture upload expired",
        ),
    }
}

#[cfg(test)]
mod tests {
    use arkret_models_collaboration::objects::capture_blob::CaptureBlobUpload;

    use super::*;
    #[tokio::test]
    async fn capture_upload_decodes_only_the_two_signed_metadata_fields_before_content() {
        let fixture =
            arkret_schema_conformance::spec_json_artifact("fixtures/call-current-fixture.json")
                .unwrap();
        let f = &fixture["capture_transcripts"];
        for (idx, kind, kat) in [
            (
                2,
                "recording_transition",
                &f["recording_codec_kat"]["vectors"][0],
            ),
            (5, "transcript_transition", &f["transcript_codec_kat"]),
        ] {
            let rows = &f["original_rows"];
            let value = &rows[idx]["event"]["payload"][kind]["capture_metadata"]["artifact"];
            let bytes =
                arkret_canonical::base64url_decode(kat["expected"]["ciphertext"].as_str().unwrap())
                    .unwrap();
            let stop: StreamCommitId =
                serde_json::from_value(rows[idx - 1]["commit"]["commit_id"].clone()).unwrap();
            let artifact = serde_json::from_value(value.clone()).unwrap();
            let service = DidCoreId::new("ak:did_core:web:media.example").unwrap();
            let request = CaptureBlobUpload::new(artifact, stop.clone(), &bytes, &service).unwrap();
            let multipart = request.multipart().unwrap();
            let boundary = multra::parse_boundary(multipart.content_type()).unwrap();
            let head = bytes::Bytes::copy_from_slice(multipart.parts()[0]);
            let (decoded, original) = metadata(head.clone(), &boundary).await.unwrap();
            assert_eq!(&serde_json::to_value(decoded).unwrap(), value);
            assert_eq!(original, stop);
            let wrong = std::str::from_utf8(&head)
                .unwrap()
                .replace("stopped_state_commit_id", "dek");
            assert!(metadata(wrong.into(), &boundary).await.is_err());
        }
    }
}

#[cfg(test)]
mod native_peer;

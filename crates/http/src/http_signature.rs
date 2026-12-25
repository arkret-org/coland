use arkret_signatures::http_signature::{
    HttpMessageVerificationError, SignatureError, SignatureInput, SignaturePolicyError,
    SignatureVerificationPolicy,
};
use ed25519_dalek::VerifyingKey;
use salvo::prelude::Request;

use crate::error::AppError;

pub(crate) fn transport_error(error: HttpMessageVerificationError) -> AppError {
    match error {
        HttpMessageVerificationError::MissingHeader("Signature" | "Signature-Input") => {
            crate::app_error!(Unauthenticated, error.to_string())
                .with_rejection_code(arkret_wire::ReasonCode::HTTP_SIGNATURE_REQUIRED)
        }
        HttpMessageVerificationError::Signature(
            SignatureError::MissingSignatureInputParameter("created" | "expires"),
        )
        | HttpMessageVerificationError::Policy(
            SignaturePolicyError::InvalidValidityWindow
            | SignaturePolicyError::CreatedInFuture
            | SignaturePolicyError::CreatedTooOld
            | SignaturePolicyError::Expired,
        ) => crate::app_error!(AuthExpired, error.to_string())
            .with_rejection_code(arkret_wire::ReasonCode::SIGNATURE_WINDOW_INVALID),
        _ => crate::app_error!(SignatureInvalid, error.to_string())
            .with_rejection_code(arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID),
    }
}

/// Check the exact representation before resolving any external key.
pub(crate) fn preflight(
    req: &Request,
    bytes: &[u8],
    policy: &SignatureVerificationPolicy,
    json: bool,
) -> Result<SignatureInput, AppError> {
    use arkret_signatures::http_signature::{
        validate_signed_canonical_json_body, verify_http_content_digest,
    };
    for name in ["signature", "signature-input"] {
        if !req.headers().contains_key(name) {
            return Err(
                crate::app_error!(Unauthenticated, "signature pair required")
                    .with_rejection_code(arkret_wire::ReasonCode::HTTP_SIGNATURE_REQUIRED),
            );
        }
    }
    for name in ["signature", "signature-input", "content-digest"] {
        if req.headers().get_all(name).iter().count() > 1 {
            return Err(
                crate::app_error!(SignatureInvalid, format!("duplicate {name}"))
                    .with_rejection_code(arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID),
            );
        }
    }
    let input = parse_signature_input_header(req).map_err(transport_error)?;
    if input.algorithm != "ed25519" {
        return Err(
            crate::app_error!(SignatureInvalid, "unsupported signature algorithm")
                .with_rejection_code(arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID),
        );
    }
    let digest = req
        .headers()
        .get("content-digest")
        .and_then(|v| v.to_str().ok());
    if bytes.is_empty() && req.headers().contains_key("content-digest") {
        return Err(
            crate::app_error!(SignatureInvalid, "unexpected digest without content")
                .with_rejection_code(arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID),
        );
    }
    policy
        .validate(
            &input,
            digest,
            arkret_canonical::Timestamp::now().as_second(),
        )
        .map_err(|e| transport_error(e.into()))?;
    verify_http_content_digest(
        digest.map(|v| ("content-digest", v)),
        bytes,
        !bytes.is_empty(),
    )
    .map_err(transport_error)?;
    if json && !bytes.is_empty() {
        validate_signed_canonical_json_body(false, bytes).map_err(transport_error)?;
    }
    Ok(input)
}

pub fn rfc9530_content_digest(bytes: &[u8]) -> String {
    arkret_signatures::http_signature::ContentDigest::compute(
        bytes,
        arkret_signatures::http_signature::ContentDigestAlgorithm::Sha256,
    )
    .wire_value
}

pub fn reject_content_encoding(
    req: &Request,
    encoded_error: impl FnOnce() -> AppError,
) -> Result<(), AppError> {
    arkret_signatures::http_signature::validate_signed_canonical_json_body(
        req.headers().contains_key("content-encoding"),
        b"{}",
    )
    .map_err(|_| encoded_error())
}

pub fn required_header(
    req: &Request,
    name: &str,
    missing_error: impl FnOnce(&str) -> AppError,
) -> Result<String, AppError> {
    req.headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .ok_or_else(|| missing_error(name))
}

pub fn parse_signature_input_header(
    req: &Request,
) -> Result<
    arkret_signatures::http_signature::SignatureInput,
    arkret_signatures::http_signature::HttpMessageVerificationError,
> {
    let header = req
        .headers()
        .get("signature-input")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or(
            arkret_signatures::http_signature::HttpMessageVerificationError::MissingHeader(
                "Signature-Input",
            ),
        )?;
    arkret_signatures::http_signature::parse_signature_input(header).map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_signed_http_request(
    req: &Request,
    target_uri: &str,
    authority: &str,
    body: &[u8],
    public_key: &VerifyingKey,
    policy: &arkret_signatures::http_signature::SignatureVerificationPolicy,
) -> Result<
    arkret_signatures::http_signature::VerifiedHttpMessageSignature,
    arkret_signatures::http_signature::HttpMessageVerificationError,
> {
    let headers = request_headers(req);
    arkret_signatures::http_signature::verify_signed_http_message(
        req.method().as_str(),
        target_uri,
        authority,
        req.uri().path(),
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        body,
        public_key,
        policy,
        arkret_canonical::Timestamp::now().as_second(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_signed_canonical_json_request(
    req: &Request,
    target_uri: &str,
    authority: &str,
    body: &[u8],
    public_key: &VerifyingKey,
    policy: &arkret_signatures::http_signature::SignatureVerificationPolicy,
) -> Result<
    arkret_signatures::http_signature::VerifiedHttpMessageSignature,
    arkret_signatures::http_signature::HttpMessageVerificationError,
> {
    let headers = request_headers(req);
    arkret_signatures::http_signature::verify_signed_canonical_json_message(
        req.method().as_str(),
        target_uri,
        authority,
        req.uri().path(),
        headers
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_str())),
        req.headers().contains_key("content-encoding"),
        body,
        public_key,
        policy,
        arkret_canonical::Timestamp::now().as_second(),
    )
}

fn request_headers(req: &Request) -> Vec<(String, String)> {
    req.headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_json_rejects_content_encoding() {
        let mut request = Request::new();
        request.headers_mut().insert(
            "content-encoding",
            salvo::http::HeaderValue::from_static("gzip"),
        );

        assert!(reject_content_encoding(&request, || AppError::param_invalid("encoded")).is_err());
    }
}

/// Call only after validating the signature and binding the authenticated subject.
pub(crate) async fn claim_transport_nonce(
    state: &crate::state::AppState,
    signer: &str,
    input: &SignatureInput,
) -> Result<(), AppError> {
    let expiry = arkret_canonical::Timestamp::from_parts(input.expires, 0).ok_or_else(|| {
        crate::app_error!(AuthExpired, "invalid signature expiry")
            .with_rejection_code(arkret_wire::ReasonCode::SIGNATURE_WINDOW_INVALID)
    })?;
    let fresh = state
        .persistence()
        .record_federation_signature_nonce(signer, &input.key_id, &input.nonce, expiry)
        .await
        .map_err(|_| {
            crate::app_error!(TemporarilyUnavailable, "transport replay store unavailable")
        })?;
    if !fresh {
        return Err(
            crate::app_error!(SignatureInvalid, "transport nonce already consumed")
                .with_rejection_code(arkret_wire::ReasonCode::HTTP_SIGNATURE_INVALID),
        );
    }
    Ok(())
}

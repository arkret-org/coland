//! Loopback Account Authority signing fixtures for exact-token introspection.
use std::fmt::Write as _;

use coland_http::config::AppConfig;
use ed25519_dalek::SigningKey;

fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[0xb7; 32])
}

pub fn issuer_key_multibase() -> String {
    arkret_canonical::ed25519_pubkey_to_did_key_multibase(issuer().verifying_key().as_bytes())
}

pub fn pin_issuer(config: &mut AppConfig) {
    config.account_authority_public_key_multibase = Some(issuer_key_multibase());
}

pub fn signed_response_headers(request: &[u8], body: &[u8]) -> String {
    let end = request
        .windows(4)
        .position(|v| v == b"\r\n\r\n")
        .expect("HTTP headers");
    let signature = std::str::from_utf8(&request[..end])
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("signature"))
        .expect("signed introspection request")
        .1
        .trim();
    let signed = arkret_signatures::internal_introspection::sign_response(
        signature,
        body,
        jiff::Timestamp::now().as_second(),
        &issuer(),
    )
    .expect("sign introspection response");
    let mut headers = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for (name, value) in signed.headers() {
        write!(headers, "{name}: {value}\r\n").unwrap();
    }
    headers.push_str("\r\n");
    headers
}

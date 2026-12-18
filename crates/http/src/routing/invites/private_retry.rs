//! Private retry bytes never travel in audit or operator views. Bind each
//! ciphertext to its purpose, destination, key and absolute expiration.
use arkret_canonical::Timestamp;
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{AppError, AppState};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    invite_retry_until_ms: i64,
    nonce: String,
    ciphertext: String,
}

fn refused() -> AppError {
    AppError::capability_denied("private Invite retry material unavailable")
}

fn cipher(state: &AppState) -> Result<XChaCha20Poly1305, AppError> {
    let root = state
        .verifier_private_keystore()?
        .load(crate::config::SERVICE_CUSTODY_KEY_REF)
        .map_err(|_| refused())?;
    if root.as_ref().len() != 32 {
        return Err(refused());
    }
    let key = Zeroizing::new(super::super::interop::hmac_sha256(
        root.as_ref(),
        b"coland.private.invite.retry.v1",
    ));
    XChaCha20Poly1305::new_from_slice(key.as_ref()).map_err(|_| refused())
}
fn aad(peer: &str, key: &str, until: i64) -> Result<Vec<u8>, AppError> {
    arkret_canonical::canonical_json_bytes(&("invite-retry-v1", peer, key, until))
        .map_err(|_| refused())
}
pub(crate) fn seal(
    state: &AppState,
    peer: &str,
    key: &str,
    expires: Timestamp,
    bytes: &[u8],
) -> Result<String, AppError> {
    let nonce = rand::random::<[u8; 24]>();
    let until = expires.as_millisecond();
    if until <= arkret_canonical::Timestamp::now().as_millisecond() {
        return Err(refused());
    }
    let sealed = cipher(state)?
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: bytes,
                aad: &aad(peer, key, until)?,
            },
        )
        .map_err(|_| refused())?;
    serde_json::to_string(&Envelope {
        invite_retry_until_ms: until,
        nonce: arkret_canonical::base64url_encode(nonce),
        ciphertext: arkret_canonical::base64url_encode(sealed),
    })
    .map_err(|_| refused())
}
pub(crate) fn open(
    state: &AppState,
    peer: &str,
    key: &str,
    sealed: &str,
) -> Result<(Timestamp, Zeroizing<Vec<u8>>), AppError> {
    let env: Envelope = serde_json::from_str(sealed).map_err(|_| refused())?;
    let until = arkret_canonical::Timestamp::from_millisecond(env.invite_retry_until_ms)
        .ok()
        .ok_or_else(refused)?;
    if until <= arkret_canonical::Timestamp::now() {
        return Err(refused());
    }
    let nonce: [u8; 24] = arkret_canonical::base64url_decode(&env.nonce)
        .map_err(|_| refused())?
        .try_into()
        .map_err(|_| refused())?;
    let ciphertext = arkret_canonical::base64url_decode(&env.ciphertext).map_err(|_| refused())?;
    let clear = cipher(state)?
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &ciphertext,
                aad: &aad(peer, key, env.invite_retry_until_ms)?,
            },
        )
        .map_err(|_| refused())?;
    Ok((until, Zeroizing::new(clear)))
}
/// Only locator deliveries use the encrypted form. A plaintext bearer or an
/// unrecognized envelope cannot be forwarded as an ordinary Invite.
pub(crate) fn delivery(
    state: &AppState,
    peer: &str,
    key: &str,
    stored: &str,
) -> Result<Option<(Timestamp, Zeroizing<Vec<u8>>)>, AppError> {
    use super::{InviteDeliveryEvidence, InviteDeliveryRequestBody};
    let private = serde_json::from_str::<Envelope>(stored)
        .is_ok()
        .then(|| open(state, peer, key, stored))
        .transpose()?;
    let bytes = private
        .as_ref()
        .map_or(stored.as_bytes(), |(_, bytes)| bytes.as_slice());
    let request: InviteDeliveryRequestBody =
        serde_json::from_slice(bytes).map_err(|_| refused())?;
    request.validate_minimal().map_err(|_| refused())?;
    if peer != request.invite_address.account_id.station_id.as_str()
        || matches!(
            request.introduction_evidence,
            InviteDeliveryEvidence::LocatorRef { .. }
        ) != private.is_some()
        || super::invite_deadline(&request.invite_event)? <= arkret_canonical::Timestamp::now()
    {
        return Err(refused());
    }
    Ok(private)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_material_requires_station_key_exact_context_and_live_window() {
        let directory = tempfile::tempdir().unwrap();
        let store = std::sync::Arc::new(
            arkret_keystore::EncryptedFileKeyStore::new(
                directory.path().join("vault"),
                crate::config::SERVICE_IDENTITY_KEYSTORE_APP,
                rand::random(),
            )
            .unwrap(),
        );
        let state = AppState::new(
            crate::config::AppConfig::test_default(),
            coland_storage_postgres::Db { pool: None },
        )
        .with_verifier_private_keystore(store.clone());
        let until = arkret_canonical::Timestamp::now() + jiff::SignedDuration::from_mins(3);
        let secret = b"private-opaque-token";
        assert!(seal(&state, "peer", "operation", until, secret).is_err());
        crate::config::provision_service_custody_key(store.as_ref()).unwrap();
        let sealed = seal(&state, "peer", "operation", until, secret).unwrap();
        assert!(!sealed.contains("private-opaque-token"));
        assert_eq!(
            open(&state, "peer", "operation", &sealed)
                .unwrap()
                .1
                .as_slice(),
            secret
        );
        assert!(open(&state, "other", "operation", &sealed).is_err());
        assert!(open(&state, "peer", "other", &sealed).is_err());
        assert!(
            seal(
                &state,
                "peer",
                "operation",
                arkret_canonical::Timestamp::now(),
                secret
            )
            .is_err()
        );
        let mut altered: Envelope = serde_json::from_str(&sealed).unwrap();
        altered.invite_retry_until_ms += 1;
        assert!(
            open(
                &state,
                "peer",
                "operation",
                &serde_json::to_string(&altered).unwrap()
            )
            .is_err()
        );
        altered.invite_retry_until_ms = 1;
        assert!(
            open(
                &state,
                "peer",
                "operation",
                &serde_json::to_string(&altered).unwrap()
            )
            .is_err()
        );
    }
}

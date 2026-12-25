//! Station-private storage for public gateway credentials and exact retry bytes.
use std::sync::OnceLock;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde_json::Value;

use super::{PersistenceError, PersistenceResult};

static KEY: OnceLock<zeroize::Zeroizing<[u8; 32]>> = OnceLock::new();

fn invalid() -> PersistenceError {
    PersistenceError::Internal("push storage key or authenticated ciphertext invalid".into())
}

/// The server loads a dedicated durable secret before starting any workers.
pub fn install_push_storage_key(bytes: &[u8]) -> PersistenceResult<()> {
    let key = zeroize::Zeroizing::new(<[u8; 32]>::try_from(bytes).map_err(|_| invalid())?);
    if KEY.get_or_init(|| key).as_slice() != bytes {
        return Err(invalid());
    }
    Ok(())
}

fn cipher() -> PersistenceResult<XChaCha20Poly1305> {
    #[cfg(test)]
    KEY.get_or_init(|| zeroize::Zeroizing::new(rand::random()));
    XChaCha20Poly1305::new_from_slice(KEY.get().ok_or_else(invalid)?.as_slice())
        .map_err(|_| invalid())
}

fn crypt(id: &str, role: &str, data: &[u8], seal: bool) -> PersistenceResult<Vec<u8>> {
    let aad = format!("coland.push.v1/{role}/{id}");
    let cipher = cipher()?;
    if seal {
        let nonce = rand::random::<[u8; 24]>();
        let encrypted = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: data,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| invalid())?;
        let mut result = nonce.to_vec();
        result.extend(encrypted);
        Ok(result)
    } else {
        let (nonce, msg) = data.split_at_checked(24).ok_or_else(invalid)?;
        cipher
            .decrypt(
                &XNonce::try_from(nonce).map_err(|_| invalid())?,
                Payload {
                    msg,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| invalid())
    }
}

pub(crate) fn freeze(id: &str, data: &[u8]) -> PersistenceResult<Vec<u8>> {
    crypt(id, "request", data, true)
}
pub(crate) fn thaw(id: &str, data: &[u8]) -> PersistenceResult<Vec<u8>> {
    crypt(id, "request", data, false)
}

pub(crate) fn protect(mut payload: Value, public: bool) -> PersistenceResult<Value> {
    if public {
        let id = payload["push_registration_handle"]
            .as_str()
            .ok_or_else(invalid)?;
        let token = payload["push_key"].as_str().ok_or_else(invalid)?;
        let sealed = crypt(id, "token", token.as_bytes(), true)?;
        payload["push_key"] = Value::String(arkret_canonical::base64url_encode(sealed));
    }
    Ok(payload)
}

pub(crate) fn reveal(mut payload: Value, public: bool) -> PersistenceResult<Value> {
    if public {
        let id = payload["push_registration_handle"]
            .as_str()
            .ok_or_else(invalid)?;
        let sealed =
            arkret_canonical::base64url_decode(payload["push_key"].as_str().ok_or_else(invalid)?)
                .map_err(|_| invalid())?;
        let token = crypt(id, "token", &sealed, false)?;
        payload["push_key"] = Value::String(String::from_utf8(token).map_err(|_| invalid())?);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn retry_material_is_bound_to_registration_and_role() {
        let original = b"opaque-provider-token";
        let mut sealed = freeze("one", original).unwrap();
        assert_ne!(sealed, freeze("one", original).unwrap());
        assert!(!sealed.windows(original.len()).any(|w| w == original));
        assert_eq!(thaw("one", &sealed).unwrap(), original);
        assert!(thaw("two", &sealed).is_err());
        assert!(crypt("one", "token", &sealed, false).is_err());
        sealed[25] ^= 1;
        assert!(thaw("one", &sealed).is_err());
        let payload = serde_json::json!({"push_registration_handle":"one","push_key":"opaque-provider-token"});
        let encrypted = protect(payload.clone(), true).unwrap();
        assert!(!encrypted.to_string().contains("opaque-provider-token"));
        assert_eq!(reveal(encrypted, true).unwrap(), payload);
    }
}

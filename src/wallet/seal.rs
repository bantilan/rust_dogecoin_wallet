//! AEAD encryption of secrets at rest (XChaCha20-Poly1305).
//!
//! Wire format: `nonce(24B) || ciphertext+tag`. Every seal uses a fresh
//! random nonce, so identical plaintexts encrypt differently. Failures (wrong
//! key, tampered bytes, truncated input) all surface as [`WalletError::AuthFailed`]
//! so callers cannot distinguish them.

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

use super::error::WalletError;
use super::kdf::KEY_LEN;

pub const NONCE_LEN: usize = 24;

/// Encrypt `plaintext` under `key`. Returns `nonce || ciphertext`.
pub fn seal(key: &[u8; KEY_LEN], plaintext: &[u8]) -> Result<Vec<u8>, WalletError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce_bytes: [u8; NONCE_LEN] = rand::random();
    let nonce = XNonce::from_slice(&nonce_bytes);
    let mut out = Vec::with_capacity(NONCE_LEN + plaintext.len() + 16);
    out.extend_from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| WalletError::Crypto("aead seal failed".to_string()))?;
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt `nonce || ciphertext` under `key`.
pub fn unseal(key: &[u8; KEY_LEN], sealed: &[u8]) -> Result<Vec<u8>, WalletError> {
    if sealed.len() < NONCE_LEN + 16 {
        return Err(WalletError::AuthFailed);
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let nonce = XNonce::from_slice(&sealed[..NONCE_LEN]);
    cipher
        .decrypt(nonce, &sealed[NONCE_LEN..])
        .map_err(|_| WalletError::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_fresh_nonce() {
        let key = [0x5au8; KEY_LEN];
        let a = seal(&key, b"seed-bytes-here").unwrap();
        let b = seal(&key, b"seed-bytes-here").unwrap();
        assert_ne!(a, b, "nonce reuse would be catastrophic");
        assert_eq!(unseal(&key, &a).unwrap(), b"seed-bytes-here");
        assert_eq!(unseal(&key, &b).unwrap(), b"seed-bytes-here");
    }

    #[test]
    fn wrong_key_tamper_truncation_all_fail() {
        let key = [0x5au8; KEY_LEN];
        let sealed = seal(&key, b"secret").unwrap();
        let wrong = [0xA5u8; KEY_LEN];
        assert!(unseal(&wrong, &sealed).is_err());
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(unseal(&key, &tampered).is_err());
        assert!(unseal(&key, &sealed[..sealed.len() - 5]).is_err());
        assert!(unseal(&key, b"short").is_err());
    }
}

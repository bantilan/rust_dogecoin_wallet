//! Argon2id password-based key derivation.
//!
//! The 32-byte output keys the wallet AEAD ([`super::seal`]). Parameters come
//! from [`SecurityConfig`](crate::config::SecurityConfig) (defaults: m=19456
//! KiB, t=2, p=1); tests use tiny parameters via [`test_params`] so the suite
//! stays fast — production code must never use those.

use argon2::{Algorithm, Argon2, Params, Version};

use super::error::WalletError;

pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

/// KDF parameters as stored alongside each wallet (needed to re-derive).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub fn new(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, WalletError> {
        // Sanity bounds: reject degenerate params that would make brute force
        // trivial (callers pass config values, so this is defense in depth).
        if m_cost_kib < 8 || t_cost < 1 || p_cost < 1 {
            return Err(WalletError::Crypto(
                "argon2 params below minimum".to_string(),
            ));
        }
        Ok(Self {
            m_cost_kib,
            t_cost,
            p_cost,
        })
    }

    /// Production defaults (mirror [`SecurityConfig`](crate::config::SecurityConfig)).
    pub fn production() -> Self {
        Self {
            m_cost_kib: 19456,
            t_cost: 2,
            p_cost: 1,
        }
    }

    /// Minimal params for unit tests only (fast, insecure).
    #[cfg(test)]
    pub fn test_params() -> Self {
        Self {
            m_cost_kib: 8,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

/// Random 16-byte salt from the OS RNG.
pub fn random_salt() -> [u8; SALT_LEN] {
    rand::random()
}

/// `Argon2id(password, salt, params)` → 32-byte key. The password bytes are
/// the caller's to zeroize; this function copies nothing out except the key.
pub fn derive_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<[u8; KEY_LEN], WalletError> {
    if password.is_empty() {
        return Err(WalletError::AuthFailed);
    }
    let argon2_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| WalletError::Crypto(format!("argon2 params rejected: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon2_params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password, salt, &mut key)
        .map_err(|e| WalletError::Crypto(format!("argon2 derive failed: {e}")))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derive_is_deterministic_for_same_inputs() {
        let salt = [0x11u8; SALT_LEN];
        let a = derive_key(b"correct horse", &salt, KdfParams::test_params()).unwrap();
        let b = derive_key(b"correct horse", &salt, KdfParams::test_params()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn different_password_or_salt_differs() {
        let salt = [0x11u8; SALT_LEN];
        let a = derive_key(b"password-one", &salt, KdfParams::test_params()).unwrap();
        let b = derive_key(b"password-two", &salt, KdfParams::test_params()).unwrap();
        assert_ne!(a, b);
        let salt2 = [0x22u8; SALT_LEN];
        let c = derive_key(b"password-one", &salt2, KdfParams::test_params()).unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn empty_password_rejected() {
        let salt = [0u8; SALT_LEN];
        assert!(matches!(
            derive_key(b"", &salt, KdfParams::test_params()),
            Err(WalletError::AuthFailed)
        ));
    }

    #[test]
    fn degenerate_params_rejected() {
        assert!(KdfParams::new(0, 1, 1).is_err());
        assert!(KdfParams::new(8, 0, 1).is_err());
        assert!(KdfParams::new(8, 1, 0).is_err());
    }
}

//! Encrypted wallet: Argon2id password → AEAD-sealed 32-byte seed at rest.
//!
//! Key hierarchy (experimental — NOT BIP32/BIP39 compatible; see gap note):
//! - `seed`: 32 random bytes, sealed with [`seal`] under the Argon2id key.
//! - account key `i`: `SHA256("dogecoin-pq-wallet/ecdsa-v1" || seed || be32(i))`,
//!   retried with a `be32(attempt)` suffix until it is a valid secp256k1
//!   scalar. Deterministic, but only this wallet can re-derive it.
//!
//! Gap (documented in `docs/MODES.md`): no BIP32 HD, no mnemonic import yet;
//! PQ keys are generated per-transaction and held in memory (never logged).
//! Secrets live in [`SecretBytes`](crate::crypto::SecretBytes) (zeroized,
//! `Debug`-redacted) and are never logged, serialized, or sent anywhere.

pub mod address;
pub mod error;
pub mod kdf;
pub mod seal;
pub mod wif;

// Public wallet API for later stages/tests; unused pieces warn in normal builds.
#[allow(unused_imports)]
pub use address::{
    decode_address, encode_address, hash160, p2pkh_address, p2pkh_script, p2sh_script,
    parse_p2pkh_script, parse_p2sh_script, HASH160_LEN,
};
pub use error::WalletError;
#[allow(unused_imports)]
pub use kdf::{derive_key, random_salt, KdfParams, KEY_LEN, SALT_LEN};
pub use wif::{parse_secret_hex, parse_wif, wif_version, WifKey};

use sha2::{Digest, Sha256};

use crate::config::Network;
use crate::crypto::{ecdsa, SecretBytes};

pub const SEED_LEN: usize = 32;
const ECDSA_DOMAIN: &[u8] = b"dogecoin-pq-wallet/ecdsa-v1";

/// A wallet record as persisted (via [`crate::storage`]): everything sensitive
/// is inside `sealed_seed`; the struct itself is safe to `Debug`-print.
#[derive(Debug, Clone)]
pub struct Wallet {
    pub name: String,
    pub network: Network,
    pub salt: [u8; SALT_LEN],
    pub kdf: KdfParams,
    /// `nonce || XChaCha20Poly1305(seed)`. Never log the plaintext.
    pub sealed_seed: Vec<u8>,
}

impl Wallet {
    /// Create a wallet: fresh random seed, sealed under the password-derived key.
    /// Returns the record plus the in-memory seed (for immediate first use).
    pub fn create(
        name: &str,
        network: Network,
        password: &[u8],
        kdf: KdfParams,
    ) -> Result<(Self, SecretBytes), WalletError> {
        if name.is_empty() {
            return Err(WalletError::InvalidInput(
                "wallet name is empty".to_string(),
            ));
        }
        let seed: [u8; SEED_LEN] = rand::random();
        let salt = random_salt();
        let key = derive_key(password, &salt, kdf)?;
        let sealed_seed = seal::seal(&key, &seed)?;
        Ok((
            Self {
                name: name.to_string(),
                network,
                salt,
                kdf,
                sealed_seed,
            },
            SecretBytes::new(seed.to_vec()),
        ))
    }

    /// Unlock: re-derive the key and unseal the seed. Wrong password and
    /// corrupt record both surface as [`WalletError::AuthFailed`].
    pub fn unlock(&self, password: &[u8]) -> Result<SecretBytes, WalletError> {
        let key = derive_key(password, &self.salt, self.kdf)?;
        let seed = seal::unseal(&key, &self.sealed_seed)?;
        if seed.len() != SEED_LEN {
            return Err(WalletError::AuthFailed);
        }
        Ok(SecretBytes::new(seed))
    }

    /// First (index-0) receiving address without unlocking to a caller-visible
    /// secret: needs the seed, so this takes it and returns only public data.
    pub fn address_at(
        seed: &SecretBytes,
        network: Network,
        index: u32,
    ) -> Result<Address, WalletError> {
        let sk = derive_ecdsa_sk(seed, index)?;
        let pk = ecdsa::public_compressed_from_secret(&sk)?;
        let addr = p2pkh_address(&pk, network.p2pkh_prefix())?;
        Ok(Address {
            index,
            address: addr,
            pubkey_compressed: pk.to_vec(),
            script_pubkey: p2pkh_script(&hash160(&pk)),
        })
    }
}

/// Public address material for one derivation index. No secrets.
#[derive(Debug, Clone)]
pub struct Address {
    pub index: u32,
    pub address: String,
    pub pubkey_compressed: Vec<u8>,
    pub script_pubkey: Vec<u8>,
}

/// Deterministic ECDSA secret key for `index` (see module docs). Retries with
/// an attempt counter in the overwhelmingly unlikely case the hash is not a
/// valid scalar (probability ~2^-128 per attempt; bounded at 256 tries).
pub fn derive_ecdsa_sk(seed: &SecretBytes, index: u32) -> Result<[u8; 32], WalletError> {
    for attempt in 0u32..256 {
        let mut h = Sha256::new();
        h.update(ECDSA_DOMAIN);
        h.update(seed.as_bytes());
        h.update(index.to_be_bytes());
        h.update(attempt.to_be_bytes());
        let candidate: [u8; 32] = h.finalize().into();
        // Validity check only; the compressed key itself is recomputed by callers.
        if ecdsa::public_compressed_from_secret(&candidate).is_ok() {
            // Zero the rejected candidates implicitly: `candidate` is a stack
            // array, overwritten each iteration; on success it is returned.
            return Ok(candidate);
        }
    }
    Err(WalletError::Crypto(
        "ecdsa derivation failed 256 attempts (unreachable)".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_kdf() -> KdfParams {
        KdfParams::test_params()
    }

    #[test]
    fn create_unlock_roundtrip() {
        let (w, seed) = Wallet::create("alice", Network::Testnet, b"pw", test_kdf()).unwrap();
        assert_eq!(w.name, "alice");
        assert_eq!(w.network, Network::Testnet);
        let back = w.unlock(b"pw").unwrap();
        assert_eq!(back.as_bytes(), seed.as_bytes());
        // Debug must not leak seed material.
        let dbg = format!("{w:?}");
        assert!(!dbg.contains(&hex::encode(seed.as_bytes())));
    }

    #[test]
    fn wrong_password_fails_without_oracle() {
        let (w, _) = Wallet::create("bob", Network::Testnet, b"right", test_kdf()).unwrap();
        assert!(matches!(w.unlock(b"wrong"), Err(WalletError::AuthFailed)));
        assert!(matches!(w.unlock(b""), Err(WalletError::AuthFailed)));
    }

    #[test]
    fn derivation_is_deterministic_and_indexed() {
        let (_, seed) = Wallet::create("c", Network::Testnet, b"pw", test_kdf()).unwrap();
        let a0 = derive_ecdsa_sk(&seed, 0).unwrap();
        let a0b = derive_ecdsa_sk(&seed, 0).unwrap();
        let a1 = derive_ecdsa_sk(&seed, 1).unwrap();
        assert_eq!(a0, a0b);
        assert_ne!(a0, a1);
        let addr0 = Wallet::address_at(&seed, Network::Testnet, 0).unwrap();
        let addr1 = Wallet::address_at(&seed, Network::Testnet, 1).unwrap();
        assert_ne!(addr0.address, addr1.address);
        // Testnet addresses start with 'm' or 'n'.
        assert!(addr0.address.starts_with('m') || addr0.address.starts_with('n'));
        let main = Wallet::address_at(&seed, Network::Mainnet, 0).unwrap();
        assert!(main.address.starts_with('D'));
        assert_eq!(addr0.script_pubkey.len(), 25);
    }

    #[test]
    fn empty_name_rejected() {
        assert!(Wallet::create("", Network::Testnet, b"pw", test_kdf()).is_err());
    }
}

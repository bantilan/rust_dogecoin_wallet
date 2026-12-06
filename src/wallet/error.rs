//! Wallet errors. Messages never include secret material — only names,
//! lengths, and counts.

use std::fmt;

#[derive(Debug)]
pub enum WalletError {
    /// Password missing, empty, or failed to unlock (same message either way
    /// so callers cannot distinguish "wrong password" from "corrupt record").
    AuthFailed,
    /// Requested wallet/address/key not found (carries the name only).
    NotFound(String),
    /// A wallet with this name already exists.
    AlreadyExists(String),
    /// Invalid input that is not secret (bad derivation index, bad WIF length…).
    InvalidInput(String),
    /// Address string failed base58check/prefix validation.
    BadAddress(String),
    /// Storage layer failure (message propagated, secrets never included).
    Storage(String),
    /// Crypto backend failure (key derivation, AEAD, KDF params).
    Crypto(String),
}

impl fmt::Display for WalletError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AuthFailed => write!(f, "wallet authentication failed"),
            Self::NotFound(n) => write!(f, "wallet not found: '{n}'"),
            Self::AlreadyExists(n) => write!(f, "wallet already exists: '{n}'"),
            Self::InvalidInput(m) => write!(f, "invalid wallet input: {m}"),
            Self::BadAddress(m) => write!(f, "invalid address: {m}"),
            Self::Storage(m) => write!(f, "wallet storage error: {m}"),
            Self::Crypto(m) => write!(f, "wallet crypto error: {m}"),
        }
    }
}

impl std::error::Error for WalletError {}

impl From<crate::crypto::CryptoError> for WalletError {
    fn from(e: crate::crypto::CryptoError) -> Self {
        Self::Crypto(e.to_string())
    }
}

//! Local signature schemes: ECDSA (secp256k1) + post-quantum Falcon-512,
//! ML-DSA-44/Dilithium2, and Raccoon-G-44.
//!
//! Design: every algorithm implements [`SignatureScheme`], so a future scheme
//! (e.g. SLH-DSA) only needs a new module + a match arm in [`scheme`] — no
//! changes to callers. Use [`Algorithm::parse`] for CLI/config strings and
//! [`scheme`] to obtain the backend.
//!
//! Backends and upstream compatibility (pins: libdogecoin branch 0.1.5-dev @
//! bf3f9df, liboqs 0.15.0 via `depends`):
//! - ECDSA: rust-bitcoin `secp256k1` crate wrapping
//!   bitcoin-core/secp256k1 — the same upstream as libdogecoin's in-tree
//!   secp256k1 subtree, with RFC 6979 deterministic nonces (libdogecoin
//!   `src/ecc.c` passes `secp256k1_nonce_function_rfc6979` explicitly; see
//!   `test/rfc6979_tests.c`). DER/compact encodings follow SEC1; signatures
//!   verify against libdogecoin `dogecoin_ecc_verify_sig`.
//! - Falcon-512 / ML-DSA-44 / legacy Dilithium2: `pqcrypto-*` crates, which
//!   wrap the PQClean `clean` implementations. liboqs builds Falcon-512 from
//!   the same PQClean upstream (`ALGORITHMS.md`), and ML-DSA-44 is byte-fixed
//!   by FIPS 204, so public-key/secret-key/signature bytes are
//!   wire-compatible with libdogecoin's `USE_LIBOQS` paths
//!   (`dogecoin_{falcon512,dilithium2}_{keypair,sign,verify}`).
//! - Raccoon-G-44: NO pure-Rust implementation exists; it is implemented only
//!   in libdogecoin's in-tree `src/raccoon_g/` port. [`raccoon`] is therefore
//!   FFI-gated and reports [`CryptoError::Unavailable`] unless this crate was
//!   built against a native libdogecoin with `USE_RACCOON_G` (see `build.rs`
//!   `libdogecoin_linked` cfg + `dogecoin_raccoong44_is_available()`).
//!
//! Security rules enforced here: secret key material lives in [`SecretBytes`]
//! (zeroized on drop, `Debug` redacted); `sign` never logs; `verify` treats
//! every malformed input as `false`/error, never a panic. No function in this
//! module performs network I/O or broadcasts anything.

pub mod commitment;
pub mod dilithium;
pub mod ecdsa;
pub mod falcon;
pub mod raccoon;

#[cfg(libdogecoin_linked)]
pub mod ffi_backend;

use std::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

/// Signature algorithms supported by this wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// secp256k1 ECDSA — always available, Dogecoin base layer.
    Ecdsa,
    /// Falcon-512 — PQ, NIST level 1.
    Falcon512,
    /// ML-DSA-44 (preferred) with legacy Dilithium2 fallback, mirroring
    /// libdogecoin `pqc_dilithium.c:get_dilithium2_alg_name()`.
    Dilithium2,
    /// Raccoon-G-44 — experimental, FFI-only.
    RaccoonG44,
}

impl Algorithm {
    /// Parse CLI/config names. Accepts the same spellings as
    /// `ffi::pqc::PqAlgorithm` plus `ecdsa`/`secp256k1`.
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "ecdsa" | "secp256k1" | "sec" => Some(Self::Ecdsa),
            "falcon512" | "falcon-512" | "falcon" => Some(Self::Falcon512),
            "dilithium2" | "dilithium" | "ml-dsa-44" | "mldsa44" => Some(Self::Dilithium2),
            "raccoong44" | "raccoon-g-44" | "raccoon" => Some(Self::RaccoonG44),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Ecdsa => "ecdsa",
            Self::Falcon512 => "falcon512",
            Self::Dilithium2 => "dilithium2",
            Self::RaccoonG44 => "raccoong44",
        }
    }

    /// 4-byte OP_RETURN commitment tag. `None` for ECDSA (no PQ commitment).
    pub fn commit_tag(self) -> Option<&'static [u8; 4]> {
        match self {
            Self::Ecdsa => None,
            Self::Falcon512 => Some(commitment::TAG_FALCON512),
            Self::Dilithium2 => Some(commitment::TAG_DILITHIUM2),
            Self::RaccoonG44 => Some(commitment::TAG_RACCOONG44),
        }
    }

    /// 8-byte carrier TAG8. `None` for ECDSA.
    pub fn carrier_tag8(self) -> Option<&'static [u8; 8]> {
        match self {
            Self::Ecdsa => None,
            Self::Falcon512 => Some(b"FLC1FULL"),
            Self::Dilithium2 => Some(b"DIL2FULL"),
            Self::RaccoonG44 => Some(b"RCG4FULL"),
        }
    }

    /// Expected carrier part count. `None` for ECDSA.
    pub fn part_total(self) -> Option<u8> {
        match self {
            Self::Ecdsa => None,
            Self::Falcon512 => Some(1),
            Self::Dilithium2 => Some(3),
            Self::RaccoonG44 => Some(24),
        }
    }

    /// PQ algorithms only (commitment/carrier capable).
    pub fn is_pq(self) -> bool {
        !matches!(self, Self::Ecdsa)
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// All PQ-capable algorithms, in carrier part-count order.
pub const PQ_ALGORITHMS: [Algorithm; 3] = [
    Algorithm::Falcon512,
    Algorithm::Dilithium2,
    Algorithm::RaccoonG44,
];

/// Every algorithm this module knows about.
pub const ALL_ALGORITHMS: [Algorithm; 4] = [
    Algorithm::Ecdsa,
    Algorithm::Falcon512,
    Algorithm::Dilithium2,
    Algorithm::RaccoonG44,
];

/// Errors from key generation, signing, verification, and encoding.
/// Deliberately coarse: callers must not learn *why* a verify failed beyond
/// the category, and messages never include key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// Input had an unexpected length (carries expected/found counts only).
    InvalidLength {
        what: &'static str,
        expected: String,
        found: usize,
    },
    /// Bytes do not decode to a valid key or signature.
    InvalidEncoding { what: &'static str },
    /// Signature verification failed (well-formed inputs, bad signature).
    VerificationFailed,
    /// Algorithm unknown to this build.
    UnsupportedAlgorithm(String),
    /// Algorithm known but its backend is not usable in this build
    /// (e.g. Raccoon-G-44 without native libdogecoin `USE_RACCOON_G`).
    Unavailable(&'static str),
    /// Native FFI call reported failure.
    Ffi(&'static str),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength {
                what,
                expected,
                found,
            } => {
                write!(
                    f,
                    "{what}: invalid length (expected {expected}, found {found})"
                )
            }
            Self::InvalidEncoding { what } => write!(f, "{what}: invalid encoding"),
            Self::VerificationFailed => write!(f, "signature verification failed"),
            Self::UnsupportedAlgorithm(a) => write!(f, "unsupported algorithm '{a}'"),
            Self::Unavailable(a) => write!(f, "{a}"),
            Self::Ffi(op) => write!(f, "native call failed: {op}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// Heap buffer for secret key material. Zeroized on drop; `Debug` redacted.
/// Never serialized, logged, or sent to the frontend.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes(<redacted {} bytes>)", self.0.len())
    }
}

/// Generated keypair. `sk` is zeroized on drop via [`SecretBytes`].
#[derive(Debug, Clone)]
pub struct KeyPair {
    pub algorithm: Algorithm,
    /// Public key bytes in the upstream serialization (see module docs).
    pub pk: Vec<u8>,
    /// Secret key bytes in the upstream serialization. Never log.
    pub sk: SecretBytes,
}

/// The interface every signature scheme implements. Object-safe so future
/// algorithms (SLH-DSA, …) plug in through [`scheme`] without touching
/// callers.
pub trait SignatureScheme: Send + Sync {
    fn algorithm(&self) -> Algorithm;

    /// Human-readable backend id, e.g. `k256-0.14/pure-rust`.
    fn backend(&self) -> &'static str;

    /// False when the backend cannot operate in this build (Raccoon without
    /// native lib). All other methods then return `Unavailable`.
    fn is_available(&self) -> bool;

    /// Exact public-key length in bytes.
    fn public_key_len(&self) -> usize;
    /// Exact secret-key length in bytes.
    fn secret_key_len(&self) -> usize;
    /// Exact signature length, or `None` for variable-length schemes
    /// (Falcon-512). See [`SignatureScheme::signature_len_max`].
    fn signature_len_exact(&self) -> Option<usize>;
    /// Maximum signature length in bytes (== exact for fixed-size schemes).
    fn signature_len_max(&self) -> usize;

    /// Generate a fresh keypair from the OS RNG.
    fn keygen(&self) -> Result<KeyPair, CryptoError>;

    /// Sign `msg` with secret key bytes. For ECDSA, `msg` must be the
    /// 32-byte digest (callers hash first); PQ schemes accept any length.
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError>;

    /// Verify a detached signature. Returns `Ok(true)` on success,
    /// `Ok(false)` on malformed/unknown-key input, and
    /// `Err(VerificationFailed)` only for well-formed-but-invalid signatures.
    /// Length mismatches are `Ok(false)`, never an error, so batch verifiers
    /// can treat `false` uniformly.
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError>;
}

/// Obtain the backend for an algorithm. Always returns a scheme object —
/// check [`SignatureScheme::is_available`] (Raccoon may be a stub).
pub fn scheme(algorithm: Algorithm) -> Box<dyn SignatureScheme> {
    match algorithm {
        Algorithm::Ecdsa => Box::new(ecdsa::EcdsaScheme),
        Algorithm::Falcon512 => Box::new(falcon::Falcon512Scheme),
        Algorithm::Dilithium2 => Box::new(dilithium::Dilithium2Scheme::default()),
        Algorithm::RaccoonG44 => Box::new(raccoon::RaccoonG44Scheme),
    }
}

/// Parse a name and obtain its backend, or `UnsupportedAlgorithm`.
pub fn scheme_by_name(name: &str) -> Result<Box<dyn SignatureScheme>, CryptoError> {
    Algorithm::parse(name)
        .map(scheme)
        .ok_or_else(|| CryptoError::UnsupportedAlgorithm(name.to_string()))
}

/// Backends usable in this build (excludes unavailable ones like Raccoon
/// without native libdogecoin).
pub fn available_schemes() -> Vec<Box<dyn SignatureScheme>> {
    ALL_ALGORITHMS
        .iter()
        .map(|a| scheme(*a))
        .filter(|s| s.is_available())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn algorithm_names_roundtrip() {
        for a in ALL_ALGORITHMS {
            assert_eq!(Algorithm::parse(a.name()), Some(a));
        }
        assert_eq!(Algorithm::parse("secp256k1"), Some(Algorithm::Ecdsa));
        assert_eq!(Algorithm::parse("ML-DSA-44"), Some(Algorithm::Dilithium2));
        assert_eq!(Algorithm::parse("FALCON"), Some(Algorithm::Falcon512));
        assert_eq!(Algorithm::parse("nope"), None);
    }

    #[test]
    fn tags_match_libdogecoin_constants() {
        assert_eq!(Algorithm::Falcon512.commit_tag().unwrap(), b"FLC1");
        assert_eq!(Algorithm::Dilithium2.commit_tag().unwrap(), b"DIL2");
        assert_eq!(Algorithm::RaccoonG44.commit_tag().unwrap(), b"RCG4");
        assert_eq!(Algorithm::Ecdsa.commit_tag(), None);
        assert_eq!(Algorithm::Falcon512.carrier_tag8().unwrap(), b"FLC1FULL");
        assert_eq!(Algorithm::Dilithium2.carrier_tag8().unwrap(), b"DIL2FULL");
        assert_eq!(Algorithm::RaccoonG44.carrier_tag8().unwrap(), b"RCG4FULL");
        assert_eq!(Algorithm::Falcon512.part_total(), Some(1));
        assert_eq!(Algorithm::Dilithium2.part_total(), Some(3));
        assert_eq!(Algorithm::RaccoonG44.part_total(), Some(24));
    }

    #[test]
    fn secret_bytes_debug_is_redacted() {
        let s = SecretBytes::new(vec![0xAA; 32]);
        let dbg = format!("{s:?}");
        assert!(!dbg.contains("aa"), "secret leaked into Debug: {dbg}");
        assert!(dbg.contains("32"), "length missing from Debug: {dbg}");
    }

    #[test]
    fn factory_covers_all_algorithms() {
        for a in ALL_ALGORITHMS {
            let s = scheme(a);
            assert_eq!(s.algorithm(), a);
            assert!(!s.backend().is_empty());
        }
        assert!(scheme_by_name("falcon512").is_ok());
        assert!(matches!(
            scheme_by_name("bogus"),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn pure_rust_schemes_always_available() {
        assert!(scheme(Algorithm::Ecdsa).is_available());
        assert!(scheme(Algorithm::Falcon512).is_available());
        assert!(scheme(Algorithm::Dilithium2).is_available());
    }
}

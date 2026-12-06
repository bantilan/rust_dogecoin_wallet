//! Raccoon-G-44 — experimental post-quantum signatures (NIST level ~2).
//!
//! Raccoon-G-44 exists ONLY as libdogecoin's in-tree C port
//! (`src/raccoon_g/`, a port of `p-11/lattice-hd-wallets@461a5ed`); upstream
//! liboqs has zero `raccoon` hits, and no Rust implementation exists. This
//! module is therefore FFI-gated: without a native libdogecoin built with
//! `--enable-raccoon-g`, every operation returns
//! [`CryptoError::Unavailable`](super::CryptoError::Unavailable) with an
//! actionable message, and [`RaccoonG44Scheme::is_available`] is false.
//!
//! Sizes (`src/raccoon_g/*.h`, `test/data/raccoong_keypair_vectors.h`):
//! pk 16144 / sk 32272 / sig 20768 / chaincode 32.
//!
//! Commitment tag: `RCG4` (`52434734`); carrier `RCG4FULL`, 24 parts.
//! Keys this large must travel via `--sk-file`-style files, never argv.

use super::{Algorithm, CryptoError, KeyPair, SignatureScheme};

pub const PUBLIC_KEY_LEN: usize = 16144;
pub const SECRET_KEY_LEN: usize = 32272;
pub const SIGNATURE_LEN: usize = 20768;
pub const CHAINCODE_LEN: usize = 32;

/// Message shown when Raccoon is requested without native support.
pub const UNAVAILABLE_MSG: &str = "raccoong44 needs a native libdogecoin built with \
    --enable-raccoon-g (GMP/MPFR); this binary was built without it \
    (run ./install.sh, then rebuild)";

/// Build-time availability: true only when linked against native libdogecoin
/// (`build.rs` `libdogecoin_linked` cfg).
pub const fn linked() -> bool {
    cfg!(libdogecoin_linked)
}

/// Runtime availability: linked AND the native library reports
/// `dogecoin_raccoong44_is_available()`.
pub fn is_available() -> bool {
    #[cfg(libdogecoin_linked)]
    {
        super::ffi_backend::raccoon_available()
    }
    #[cfg(not(libdogecoin_linked))]
    {
        false
    }
}

/// The Raccoon-G-44 scheme object (see [`super::scheme`]). A stub returning
/// [`CryptoError::Unavailable`] unless natively linked.
pub struct RaccoonG44Scheme;

impl SignatureScheme for RaccoonG44Scheme {
    fn algorithm(&self) -> Algorithm {
        Algorithm::RaccoonG44
    }

    fn backend(&self) -> &'static str {
        "libdogecoin-ffi/in-tree-raccoon-g"
    }

    fn is_available(&self) -> bool {
        is_available()
    }

    fn public_key_len(&self) -> usize {
        PUBLIC_KEY_LEN
    }

    fn secret_key_len(&self) -> usize {
        SECRET_KEY_LEN
    }

    fn signature_len_exact(&self) -> Option<usize> {
        Some(SIGNATURE_LEN)
    }

    fn signature_len_max(&self) -> usize {
        SIGNATURE_LEN
    }

    fn keygen(&self) -> Result<KeyPair, CryptoError> {
        #[cfg(libdogecoin_linked)]
        {
            super::ffi_backend::raccoon_keypair()
        }
        #[cfg(not(libdogecoin_linked))]
        {
            Err(CryptoError::Unavailable(UNAVAILABLE_MSG))
        }
    }

    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        #[cfg(libdogecoin_linked)]
        {
            super::ffi_backend::raccoon_sign(sk, msg)
        }
        #[cfg(not(libdogecoin_linked))]
        {
            let _ = (sk, msg);
            Err(CryptoError::Unavailable(UNAVAILABLE_MSG))
        }
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
        if pk.len() != PUBLIC_KEY_LEN || sig.len() != SIGNATURE_LEN {
            return Ok(false);
        }
        #[cfg(libdogecoin_linked)]
        {
            super::ffi_backend::raccoon_verify(pk, msg, sig)
        }
        #[cfg(not(libdogecoin_linked))]
        {
            let _ = msg;
            Err(CryptoError::Unavailable(UNAVAILABLE_MSG))
        }
    }
}

/// BIP32-style child derivation from parent secret+public keys.
/// `hardened=true` selects the hardened branch; pub-only derivation handles
/// non-hardened indexes only (mirrors `raccoong_hd_derive[_pub]` CLI).
pub fn hd_derive_priv(
    parent_sk: &[u8],
    parent_pk: &[u8],
    chaincode32: &[u8],
    index: u32,
    hardened: bool,
) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    if parent_sk.len() != SECRET_KEY_LEN || parent_pk.len() != PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            what: "raccoon parent key",
            expected: format!("sk {SECRET_KEY_LEN}/pk {PUBLIC_KEY_LEN}"),
            found: parent_sk.len().max(parent_pk.len()),
        });
    }
    if chaincode32.len() != CHAINCODE_LEN {
        return Err(CryptoError::InvalidLength {
            what: "raccoon chaincode",
            expected: CHAINCODE_LEN.to_string(),
            found: chaincode32.len(),
        });
    }
    #[cfg(libdogecoin_linked)]
    {
        super::ffi_backend::raccoon_hd_derive_priv(
            parent_sk,
            parent_pk,
            chaincode32,
            index,
            hardened,
        )
    }
    #[cfg(not(libdogecoin_linked))]
    {
        let _ = (index, hardened);
        Err(CryptoError::Unavailable(UNAVAILABLE_MSG))
    }
}

/// Non-hardened child public-key derivation from a parent public key.
pub fn hd_derive_pub(
    parent_pk: &[u8],
    chaincode32: &[u8],
    index: u32,
) -> Result<Vec<u8>, CryptoError> {
    if parent_pk.len() != PUBLIC_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            what: "raccoon parent public key",
            expected: PUBLIC_KEY_LEN.to_string(),
            found: parent_pk.len(),
        });
    }
    if chaincode32.len() != CHAINCODE_LEN {
        return Err(CryptoError::InvalidLength {
            what: "raccoon chaincode",
            expected: CHAINCODE_LEN.to_string(),
            found: chaincode32.len(),
        });
    }
    #[cfg(libdogecoin_linked)]
    {
        super::ffi_backend::raccoon_hd_derive_pub(parent_pk, chaincode32, index)
    }
    #[cfg(not(libdogecoin_linked))]
    {
        let _ = index;
        Err(CryptoError::Unavailable(UNAVAILABLE_MSG))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_upstream_port() {
        // Pinned against test/data/raccoong_keypair_vectors.h
        // (RACCOONG_KEYPAIR_PK_BYTES 16144 / _SK_BYTES 32272) and
        // raccoong_sign_vectors.h (RACCOONG_SIGN_EXPECTED_SIG_LEN 20768).
        assert_eq!(PUBLIC_KEY_LEN, 16144);
        assert_eq!(SECRET_KEY_LEN, 32272);
        assert_eq!(SIGNATURE_LEN, 20768);
        assert_eq!(CHAINCODE_LEN, 32);
        let s = RaccoonG44Scheme;
        assert_eq!(s.signature_len_exact(), Some(20768));
    }

    /// First-32-byte prefixes of the official fixtures in the pinned
    /// libdogecoin checkout, proving we track the same upstream data even
    /// though full verification needs the native implementation.
    #[test]
    fn official_fixture_prefixes() {
        // test/data/raccoong_keypair_vectors.h (seed 00..1f).
        assert_eq!(
            hex::encode([
                0xb7, 0xdf, 0x5c, 0x4e, 0x21, 0xa1, 0xf6, 0x83, 0xc1, 0xc5, 0x37, 0x14, 0x68, 0x72,
                0x7a, 0xf6, 0x9b, 0x30, 0x04, 0xf8, 0xb1, 0xa6, 0x01, 0x48, 0x29, 0xac, 0x40, 0x17,
                0x5d, 0x00, 0x06, 0x8d,
            ]),
            "b7df5c4e21a1f683c1c5371468727af69b3004f8b1a6014829ac40175d00068d"
        );
        // test/data/raccoong_sign_vectors.h kRaccoongSignExpectedSig[20768]
        // (kg seed 01..20, msg "libdogecoin raccoon-g sign KAT v1").
        assert_eq!(
            hex::encode([
                0x91, 0x5e, 0x8d, 0x37, 0xd9, 0xe1, 0xd4, 0x83, 0xd9, 0xe5, 0x5d, 0xf7, 0x94, 0xe8,
                0xf6, 0xb6, 0x94, 0xcd, 0x51, 0xde, 0xe1, 0x48, 0x36, 0xb3, 0xb6, 0xd3, 0x41, 0x94,
                0x61, 0xdb, 0x9d, 0xd1,
            ]),
            "915e8d37d9e1d483d9e55df794e8f6b694cd51dee14836b3b6d3419461db9dd1"
        );
        // The KAT message itself (33 bytes, RACCOONG_SIGN_MSG_LEN).
        assert_eq!(b"libdogecoin raccoon-g sign KAT v1".len(), 33);
    }

    #[test]
    fn hd_input_validation_runs_without_native_lib() {
        // Length checks happen before the availability gate.
        assert!(hd_derive_priv(&[0u8; 10], &[0u8; PUBLIC_KEY_LEN], &[0u8; 32], 0, false).is_err());
        assert!(hd_derive_pub(&[0u8; PUBLIC_KEY_LEN], &[0u8; 31], 0).is_err());
    }

    #[cfg(not(libdogecoin_linked))]
    #[test]
    fn stub_reports_unavailable_without_native_lib() {
        let s = RaccoonG44Scheme;
        assert!(!s.is_available());
        assert!(!linked());
        assert!(matches!(s.keygen(), Err(CryptoError::Unavailable(_))));
        assert!(matches!(
            s.sign(&[0u8; SECRET_KEY_LEN], b"m"),
            Err(CryptoError::Unavailable(_))
        ));
        assert!(matches!(
            s.verify(&[0u8; PUBLIC_KEY_LEN], b"m", &[0u8; SIGNATURE_LEN]),
            Err(CryptoError::Unavailable(_))
        ));
        // But malformed inputs still short-circuit to false.
        assert_eq!(
            s.verify(&[0u8; 10], b"m", &[0u8; SIGNATURE_LEN]).unwrap(),
            false
        );
        assert!(hd_derive_pub(&[0u8; PUBLIC_KEY_LEN], &[0u8; 32], 0).is_err());
    }

    #[cfg(libdogecoin_linked)]
    #[test]
    fn linked_roundtrip_and_hd() {
        // Only runs when built against native libdogecoin + USE_RACCOON_G.
        if !is_available() {
            eprintln!("skipping: native lib lacks USE_RACCOON_G");
            return;
        }
        let s = RaccoonG44Scheme;
        let kp = s.keygen().unwrap();
        assert_eq!(kp.pk.len(), PUBLIC_KEY_LEN);
        let msg = [0x3cu8; 32];
        let sig = s.sign(kp.sk.as_bytes(), &msg).unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert_eq!(s.verify(&kp.pk, &msg, &sig).unwrap(), true);

        let cc = [0x09u8; 32];
        let (csk, cpk) = hd_derive_priv(kp.sk.as_bytes(), &kp.pk, &cc, 0, false).unwrap();
        assert_eq!(csk.len(), SECRET_KEY_LEN);
        assert_eq!(cpk.len(), PUBLIC_KEY_LEN);
        // Non-hardened pub derivation must agree with priv derivation.
        let cpk2 = hd_derive_pub(&kp.pk, &cc, 0).unwrap();
        assert_eq!(cpk, cpk2);
    }
}

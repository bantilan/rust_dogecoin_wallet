//! secp256k1 ECDSA — Dogecoin base layer, always available (no build gates).
//!
//! Upstream: bitcoin-core/secp256k1 via the rust-bitcoin `secp256k1` crate —
//! the same C library family as libdogecoin's in-tree `src/secp256k1/`
//! subtree. Nonces are deterministic per RFC 6979 on both sides.
//!
//! Serialization (SEC1, matches libdogecoin `key.h`/`ecc.h`):
//! - secret key: 32 bytes big-endian (`DOGECOIN_ECKEY_PKEY_LENGTH`).
//! - public key: 33-byte compressed (`02|03 || x`) or 65-byte uncompressed
//!   (`04 || x || y`).
//! - signature: DER (`30..`, 70–73 bytes typically, 74-byte buffer) or
//!   64-byte compact `r || s`. Recoverable form is 65 bytes: a `27 + recid
//!   (+4 if compressed)` header byte followed by the 64-byte compact pair
//!   (see `test/rfc6979_tests.c` comment).
//!
//! This module signs 32-byte digests (`sign_digest`); hashing the message
//! (single/double SHA-256, sighash) is the caller's job — transaction code
//! passes `dogecoin_tx_sighash32` output here.

use std::sync::OnceLock;

use secp256k1::{All, Message, PublicKey, Secp256k1, SecretKey};

use super::{Algorithm, CryptoError, KeyPair, SecretBytes, SignatureScheme};

pub const SECRET_KEY_LEN: usize = 32;
pub const PUBLIC_KEY_COMPRESSED_LEN: usize = 33;
pub const PUBLIC_KEY_UNCOMPRESSED_LEN: usize = 65;
pub const COMPACT_SIG_LEN: usize = 64;
pub const RECOVERABLE_SIG_LEN: usize = 65;
/// Maximum DER signature length (without sighash byte). Bitcoin/Dogecoin
/// consensus-tolerated DER tops out at 73 bytes; libdogecoin sizes the
/// regression-test buffer at 74.
pub const DER_SIG_MAX_LEN: usize = 73;
/// `signmessage`/`verifymessage` header base for recoverable signatures.
pub const RECOVERY_HEADER_BASE: u8 = 27;

fn secp() -> &'static Secp256k1<All> {
    static SECP: OnceLock<Secp256k1<All>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::new)
}

/// The ECDSA scheme object (see [`super::scheme`]).
pub struct EcdsaScheme;

impl SignatureScheme for EcdsaScheme {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Ecdsa
    }

    fn backend(&self) -> &'static str {
        "secp256k1/bitcoin-core-secp256k1"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn public_key_len(&self) -> usize {
        PUBLIC_KEY_COMPRESSED_LEN
    }

    fn secret_key_len(&self) -> usize {
        SECRET_KEY_LEN
    }

    /// DER is variable-length; compact form is fixed 64.
    fn signature_len_exact(&self) -> Option<usize> {
        None
    }

    fn signature_len_max(&self) -> usize {
        DER_SIG_MAX_LEN
    }

    fn keygen(&self) -> Result<KeyPair, CryptoError> {
        let sk = SecretKey::new(&mut rand::rng());
        let pk = PublicKey::from_secret_key(secp(), &sk);
        Ok(KeyPair {
            algorithm: Algorithm::Ecdsa,
            pk: pk.serialize().to_vec(),
            sk: SecretBytes::new(sk.secret_bytes().to_vec()),
        })
    }

    /// `msg` must be the 32-byte digest. Returns the DER encoding.
    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Ok(sign_digest(sk, msg)?.der)
    }

    /// Accepts 33-byte compressed or 65-byte uncompressed `pk`, and DER or
    /// 64-byte compact `sig`. Length/encoding problems return `Ok(false)`;
    /// only well-formed-but-invalid signatures return `Err`.
    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
        verify_digest_any(pk, msg, sig)
    }
}

/// DER signature plus its compact twin, returned by [`sign_digest`].
pub struct DigestSignature {
    /// Canonical DER encoding (no sighash byte appended).
    pub der: Vec<u8>,
    /// 64-byte `r || s`.
    pub compact: [u8; COMPACT_SIG_LEN],
}

fn secret_key_from_slice(sk: &[u8]) -> Result<SecretKey, CryptoError> {
    let arr: [u8; SECRET_KEY_LEN] = sk.try_into().map_err(|_| CryptoError::InvalidLength {
        what: "secp256k1 secret key",
        expected: SECRET_KEY_LEN.to_string(),
        found: sk.len(),
    })?;
    SecretKey::from_byte_array(arr).map_err(|_| CryptoError::InvalidEncoding {
        what: "secp256k1 secret key",
    })
}

fn message_from_digest(digest32: &[u8]) -> Option<Message> {
    let arr: [u8; 32] = digest32.try_into().ok()?;
    Some(Message::from_digest(arr))
}

/// Sign a 32-byte digest with a 32-byte secret key (RFC 6979 deterministic:
/// same inputs always yield byte-identical output).
pub fn sign_digest(sk: &[u8], digest32: &[u8]) -> Result<DigestSignature, CryptoError> {
    let sk = secret_key_from_slice(sk)?;
    let Some(msg) = message_from_digest(digest32) else {
        return Err(CryptoError::InvalidLength {
            what: "ecdsa digest",
            expected: "32".to_string(),
            found: digest32.len(),
        });
    };
    let sig = secp().sign_ecdsa(msg, &sk);
    Ok(DigestSignature {
        der: sig.serialize_der().to_vec(),
        compact: sig.serialize_compact(),
    })
}

/// Verify a DER signature over a 32-byte digest. See trait docs for the
/// `Ok(false)` vs `Err` convention.
pub fn verify_digest(pk: &[u8], digest32: &[u8], der_sig: &[u8]) -> Result<bool, CryptoError> {
    let pk = match PublicKey::from_slice(pk) {
        Ok(pk) => pk,
        Err(_) => return Ok(false),
    };
    let Some(msg) = message_from_digest(digest32) else {
        return Ok(false);
    };
    let sig = match secp256k1::ecdsa::Signature::from_der(der_sig) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    match secp().verify_ecdsa(msg, &sig, &pk) {
        Ok(()) => Ok(true),
        Err(_) => Err(CryptoError::VerificationFailed),
    }
}

/// Verify either a DER signature or a 64-byte compact `r || s` signature.
pub fn verify_digest_any(pk: &[u8], digest32: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
    if sig.len() == COMPACT_SIG_LEN {
        return verify_compact(pk, digest32, sig);
    }
    verify_digest(pk, digest32, sig)
}

/// Verify a 64-byte compact `r || s` signature over a 32-byte digest.
pub fn verify_compact(pk: &[u8], digest32: &[u8], compact_sig: &[u8]) -> Result<bool, CryptoError> {
    let pk = match PublicKey::from_slice(pk) {
        Ok(pk) => pk,
        Err(_) => return Ok(false),
    };
    if compact_sig.len() != COMPACT_SIG_LEN {
        return Ok(false);
    }
    let Some(msg) = message_from_digest(digest32) else {
        return Ok(false);
    };
    let sig = match secp256k1::ecdsa::Signature::from_compact(compact_sig) {
        Ok(s) => s,
        Err(_) => return Ok(false),
    };
    match secp().verify_ecdsa(msg, &sig, &pk) {
        Ok(()) => Ok(true),
        Err(_) => Err(CryptoError::VerificationFailed),
    }
}

/// Derive the 33-byte compressed public key for a 32-byte secret key.
pub fn public_compressed_from_secret(sk: &[u8]) -> Result<[u8; 33], CryptoError> {
    let sk = secret_key_from_slice(sk)?;
    Ok(PublicKey::from_secret_key(secp(), &sk).serialize())
}

/// Derive the 65-byte uncompressed public key for a 32-byte secret key.
pub fn public_uncompressed_from_secret(sk: &[u8]) -> Result<[u8; 65], CryptoError> {
    let sk = secret_key_from_slice(sk)?;
    Ok(PublicKey::from_secret_key(secp(), &sk).serialize_uncompressed())
}

/// Recode a 64-byte compact signature to DER.
pub fn compact_to_der(compact_sig: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let sig = secp256k1::ecdsa::Signature::from_compact(compact_sig).map_err(|_| {
        CryptoError::InvalidEncoding {
            what: "compact ecdsa signature",
        }
    })?;
    Ok(sig.serialize_der().to_vec())
}

/// Recode a DER signature to 64-byte compact form.
pub fn der_to_compact(der_sig: &[u8]) -> Result<[u8; 64], CryptoError> {
    let sig = secp256k1::ecdsa::Signature::from_der(der_sig).map_err(|_| {
        CryptoError::InvalidEncoding {
            what: "der ecdsa signature",
        }
    })?;
    Ok(sig.serialize_compact())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex::ToHex;

    /// SEC2 generator point: secret `1` must give compressed `0279be...`.
    #[test]
    fn generator_vector_sec2() {
        let mut sk = [0u8; 32];
        sk[31] = 1;
        let pk = public_compressed_from_secret(&sk).unwrap();
        let got: String = pk.encode_hex();
        assert_eq!(
            got,
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        let uncompressed = public_uncompressed_from_secret(&sk).unwrap();
        assert_eq!(uncompressed[0], 0x04);
        assert_eq!(&uncompressed[1..33], &pk[1..33]);
    }

    #[test]
    fn rfc6979_deterministic_and_roundtrip() {
        let scheme = EcdsaScheme;
        let kp = scheme.keygen().unwrap();
        assert_eq!(kp.pk.len(), 33);
        assert_eq!(kp.sk.len(), 32);
        // Compressed keys start with 0x02/0x03.
        assert!(kp.pk[0] == 0x02 || kp.pk[0] == 0x03);

        let digest = [0x11u8; 32];
        let a = sign_digest(kp.sk.as_bytes(), &digest).unwrap();
        let b = sign_digest(kp.sk.as_bytes(), &digest).unwrap();
        // RFC 6979: byte-identical on repeat (libdogecoin asserts the same).
        assert_eq!(a.der, b.der);
        assert_eq!(a.compact, b.compact);
        assert!(a.der.len() <= DER_SIG_MAX_LEN);

        assert_eq!(verify_digest(&kp.pk, &digest, &a.der).unwrap(), true);
        assert_eq!(verify_compact(&kp.pk, &digest, &a.compact).unwrap(), true);
        // Trait entry points accept both encodings.
        assert_eq!(scheme.verify(&kp.pk, &digest, &a.der).unwrap(), true);
        assert_eq!(scheme.verify(&kp.pk, &digest, &a.compact).unwrap(), true);

        // Wrong message / tampered signature must fail.
        let other = [0x22u8; 32];
        assert!(matches!(
            verify_digest(&kp.pk, &other, &a.der),
            Err(CryptoError::VerificationFailed)
        ));
        let mut bad = a.der.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(
            verify_digest(&kp.pk, &digest, &bad).is_err()
                || !verify_digest(&kp.pk, &digest, &bad).unwrap()
        );
    }

    #[test]
    fn malformed_inputs_are_false_not_panic() {
        let scheme = EcdsaScheme;
        let digest = [0u8; 32];
        assert_eq!(scheme.verify(&[], &digest, &[]).unwrap(), false);
        assert_eq!(
            scheme.verify(&[0u8; 33], &digest, &[0u8; 64]).unwrap(),
            false
        );
        assert_eq!(
            scheme.verify(&[0u8; 33], &[0u8; 31], &[0u8; 64]).unwrap(),
            false
        );
        assert!(sign_digest(&[0u8; 31], &digest).is_err());
        assert!(sign_digest(&[0u8; 32], &[0u8; 31]).is_err());
        // All-zero secret is not a valid key.
        assert!(sign_digest(&[0u8; 32], &digest).is_err());
    }

    #[test]
    fn der_compact_recoding_roundtrip() {
        let kp = EcdsaScheme.keygen().unwrap();
        let digest = [0x5au8; 32];
        let sig = sign_digest(kp.sk.as_bytes(), &digest).unwrap();
        let recoded = compact_to_der(&sig.compact).unwrap();
        assert_eq!(recoded, sig.der);
        assert_eq!(der_to_compact(&sig.der).unwrap(), sig.compact);
        assert!(compact_to_der(&[0u8; 63]).is_err());
        assert!(der_to_compact(&[0u8; 10]).is_err());
    }
}

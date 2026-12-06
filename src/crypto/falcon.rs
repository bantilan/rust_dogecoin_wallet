//! Falcon-512 — post-quantum signatures, NIST level 1.
//!
//! Upstream: PQClean `falcon-512/clean` via `pqcrypto-falcon`. liboqs builds
//! its `OQS_SIG_alg_falcon_512` from the same PQClean upstream
//! (`ALGORITHMS.md`: "PQClean", Tier 3 Community), so the key and signature
//! bytes produced here are wire-compatible with libdogecoin's
//! `dogecoin_falcon512_{keypair,sign,verify}` (`USE_LIBOQS`).
//!
//! Sizes (`sig_falcon.h:8-11`, `ffi.rs`):
//! pk 897 / sk 1281 / sig variable, max 752 bytes (typically ~652–666;
//! libdogecoin docs quote ~690, mainnet TX_R `a65bbc…` carries 655).
//! Falcon signing is randomized: the same message signed twice yields two
//! different (both valid) signatures.
//!
//! Commitment tag: `FLC1` (`464c4331`); carrier `FLC1FULL`, 1 part.

use pqcrypto_falcon::falcon512 as pq;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};

use super::{Algorithm, CryptoError, KeyPair, SecretBytes, SignatureScheme};

pub const PUBLIC_KEY_LEN: usize = 897;
pub const SECRET_KEY_LEN: usize = 1281;
/// Maximum signature length. There is no fixed length for Falcon.
pub const SIGNATURE_MAX_LEN: usize = 752;

/// The Falcon-512 scheme object (see [`super::scheme`]).
pub struct Falcon512Scheme;

impl SignatureScheme for Falcon512Scheme {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Falcon512
    }

    fn backend(&self) -> &'static str {
        "pqcrypto-falcon/PQClean-clean"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn public_key_len(&self) -> usize {
        PUBLIC_KEY_LEN
    }

    fn secret_key_len(&self) -> usize {
        SECRET_KEY_LEN
    }

    fn signature_len_exact(&self) -> Option<usize> {
        None
    }

    fn signature_len_max(&self) -> usize {
        SIGNATURE_MAX_LEN
    }

    fn keygen(&self) -> Result<KeyPair, CryptoError> {
        let (pk, sk) = pq::keypair();
        debug_assert_eq!(pk.as_bytes().len(), PUBLIC_KEY_LEN);
        debug_assert_eq!(sk.as_bytes().len(), SECRET_KEY_LEN);
        Ok(KeyPair {
            algorithm: Algorithm::Falcon512,
            pk: pk.as_bytes().to_vec(),
            sk: SecretBytes::new(sk.as_bytes().to_vec()),
        })
    }

    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        detached_sign(sk, msg)
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
        verify_detached(pk, msg, sig)
    }
}

/// Generate a keypair. Returns `(pk_bytes, sk_bytes)`.
pub fn keypair() -> (Vec<u8>, SecretBytes) {
    let (pk, sk) = pq::keypair();
    (
        pk.as_bytes().to_vec(),
        SecretBytes::new(sk.as_bytes().to_vec()),
    )
}

/// Sign `msg` (any length; transaction code passes the 32-byte sighash32).
pub fn detached_sign(sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sk.len() != SECRET_KEY_LEN {
        return Err(CryptoError::InvalidLength {
            what: "falcon-512 secret key",
            expected: SECRET_KEY_LEN.to_string(),
            found: sk.len(),
        });
    }
    let sk = pq::SecretKey::from_bytes(sk).map_err(|_| CryptoError::InvalidEncoding {
        what: "falcon-512 secret key",
    })?;
    Ok(pq::detached_sign(msg, &sk).as_bytes().to_vec())
}

/// Verify a detached signature. See trait docs for the `Ok(false)` convention.
pub fn verify_detached(pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
    if pk.len() != PUBLIC_KEY_LEN || sig.len() > SIGNATURE_MAX_LEN || sig.is_empty() {
        return Ok(false);
    }
    let pk = match pq::PublicKey::from_bytes(pk) {
        Ok(pk) => pk,
        Err(_) => return Ok(false),
    };
    let sig = match pq::DetachedSignature::from_bytes(sig) {
        Ok(sig) => sig,
        Err(_) => return Ok(false),
    };
    match pq::verify_detached_signature(&sig, msg, &pk) {
        Ok(()) => Ok(true),
        Err(_) => Err(CryptoError::VerificationFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sizes pinned against liboqs `sig_falcon.h` and PQClean `api.h`.
    #[test]
    fn sizes_match_upstream() {
        assert_eq!(pq::public_key_bytes(), PUBLIC_KEY_LEN);
        assert_eq!(pq::secret_key_bytes(), SECRET_KEY_LEN);
        assert_eq!(pq::signature_bytes(), SIGNATURE_MAX_LEN);
    }

    #[test]
    fn roundtrip_over_sighash_sized_message() {
        let scheme = Falcon512Scheme;
        let kp = scheme.keygen().unwrap();
        assert_eq!(kp.pk.len(), PUBLIC_KEY_LEN);
        assert_eq!(kp.sk.len(), SECRET_KEY_LEN);

        // Transaction code signs the 32-byte sighash32.
        let msg = [0xabu8; 32];
        let sig = scheme.sign(kp.sk.as_bytes(), &msg).unwrap();
        assert!(!sig.is_empty() && sig.len() <= SIGNATURE_MAX_LEN);
        assert_eq!(scheme.verify(&kp.pk, &msg, &sig).unwrap(), true);

        // Empty and long messages work too.
        for m in [vec![], vec![0x01; 1024]] {
            let s = scheme.sign(kp.sk.as_bytes(), &m).unwrap();
            assert_eq!(scheme.verify(&kp.pk, &m, &s).unwrap(), true);
        }
    }

    #[test]
    fn randomized_signatures_both_verify() {
        let scheme = Falcon512Scheme;
        let kp = scheme.keygen().unwrap();
        let msg = b"dogecoin falcon test";
        let a = scheme.sign(kp.sk.as_bytes(), msg).unwrap();
        let b = scheme.sign(kp.sk.as_bytes(), msg).unwrap();
        assert_eq!(scheme.verify(&kp.pk, msg, &a).unwrap(), true);
        assert_eq!(scheme.verify(&kp.pk, msg, &b).unwrap(), true);
    }

    #[test]
    fn tampering_and_wrong_inputs_fail() {
        let scheme = Falcon512Scheme;
        let kp = scheme.keygen().unwrap();
        let other = scheme.keygen().unwrap();
        let msg = [0x42u8; 32];
        let sig = scheme.sign(kp.sk.as_bytes(), &msg).unwrap();

        // Wrong message / wrong key.
        assert!(scheme.verify(&kp.pk, &[0x43u8; 32], &sig).is_err());
        assert!(scheme.verify(&other.pk, &msg, &sig).is_err());

        // Bit-flipped signature.
        let mut bad = sig.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0x01;
        assert!(
            scheme.verify(&kp.pk, &msg, &bad).is_err()
                || !scheme.verify(&kp.pk, &msg, &bad).unwrap()
        );

        // Truncated key / oversized sig are clean `false`.
        assert_eq!(scheme.verify(&kp.pk[..100], &msg, &sig).unwrap(), false);
        assert_eq!(scheme.verify(&kp.pk, &msg, &vec![0u8; 753]).unwrap(), false);
        assert_eq!(scheme.verify(&kp.pk, &msg, &[]).unwrap(), false);

        // Wrong secret-key length is an error, not a panic.
        assert!(scheme.sign(&[0u8; 64], &msg).is_err());
    }
}

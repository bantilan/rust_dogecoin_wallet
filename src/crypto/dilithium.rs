//! Dilithium2 / ML-DSA-44 — post-quantum signatures, NIST level 2.
//!
//! libdogecoin's `pqc_dilithium.c:get_dilithium2_alg_name()` probes liboqs for
//! `"ML-DSA-44"` first and falls back to legacy `"Dilithium2"`, so on any
//! modern liboqs the `dilithium2` path *is* ML-DSA-44. This module mirrors
//! that preference: [`Variant::MlDsa44`] is the default, [`Variant::Dilithium2`]
//! covers pre-rename peers. Both have identical sizes (pk 1312 / sk 2560 /
//! sig 2420) but are different algorithms — a signature from one never
//! verifies under the other (tested below).
//!
//! Upstream: PQClean `ml-dsa-44/clean` (`pqcrypto-mldsa`) and
//! `dilithium2/clean` (`pqcrypto-dilithium`). ML-DSA-44 bytes are fixed by
//! FIPS 204, so they match liboqs/libdogecoin exactly.
//!
//! Commitment tag: `DIL2` (`44494c32`); carrier `DIL2FULL`, 3 parts.

use pqcrypto_dilithium::dilithium2 as legacy;
use pqcrypto_mldsa::mldsa44 as mldsa;
use pqcrypto_traits::sign::{DetachedSignature as _, PublicKey as _, SecretKey as _};

use super::{Algorithm, CryptoError, KeyPair, SecretBytes, SignatureScheme};

pub const PUBLIC_KEY_LEN: usize = 1312;
pub const SECRET_KEY_LEN: usize = 2560;
pub const SIGNATURE_LEN: usize = 2420;

/// Which wire algorithm the `dilithium2` name maps to. Mirrors libdogecoin's
/// `get_dilithium2_alg_name()` probe order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Variant {
    /// FIPS 204 ML-DSA-44. Preferred; what modern liboqs negotiates.
    #[default]
    MlDsa44,
    /// Pre-rename Dilithium2. Same sizes, different bytes.
    Dilithium2,
}

impl Variant {
    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::Dilithium2 => "Dilithium2",
        }
    }
}

/// The Dilithium2 scheme object, defaulting to [`Variant::MlDsa44`].
/// Use [`Dilithium2Scheme::legacy`] for pre-rename Dilithium2 peers.
pub struct Dilithium2Scheme {
    variant: Variant,
}

impl Dilithium2Scheme {
    pub fn new(variant: Variant) -> Self {
        Self { variant }
    }

    pub fn legacy() -> Self {
        Self::new(Variant::Dilithium2)
    }

    pub fn variant(&self) -> Variant {
        self.variant
    }
}

impl Default for Dilithium2Scheme {
    fn default() -> Self {
        Self::new(Variant::MlDsa44)
    }
}

impl SignatureScheme for Dilithium2Scheme {
    fn algorithm(&self) -> Algorithm {
        Algorithm::Dilithium2
    }

    fn backend(&self) -> &'static str {
        match self.variant {
            Variant::MlDsa44 => "pqcrypto-mldsa/PQClean-clean",
            Variant::Dilithium2 => "pqcrypto-dilithium/PQClean-clean",
        }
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
        Some(SIGNATURE_LEN)
    }

    fn signature_len_max(&self) -> usize {
        SIGNATURE_LEN
    }

    fn keygen(&self) -> Result<KeyPair, CryptoError> {
        let (pk, sk) = match self.variant {
            Variant::MlDsa44 => {
                let (pk, sk) = mldsa::keypair();
                (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
            Variant::Dilithium2 => {
                let (pk, sk) = legacy::keypair();
                (pk.as_bytes().to_vec(), sk.as_bytes().to_vec())
            }
        };
        debug_assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        debug_assert_eq!(sk.len(), SECRET_KEY_LEN);
        Ok(KeyPair {
            algorithm: Algorithm::Dilithium2,
            pk,
            sk: SecretBytes::new(sk),
        })
    }

    fn sign(&self, sk: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if sk.len() != SECRET_KEY_LEN {
            return Err(CryptoError::InvalidLength {
                what: "dilithium secret key",
                expected: SECRET_KEY_LEN.to_string(),
                found: sk.len(),
            });
        }
        let sig = match self.variant {
            Variant::MlDsa44 => {
                let sk =
                    mldsa::SecretKey::from_bytes(sk).map_err(|_| CryptoError::InvalidEncoding {
                        what: "ml-dsa-44 secret key",
                    })?;
                mldsa::detached_sign(msg, &sk).as_bytes().to_vec()
            }
            Variant::Dilithium2 => {
                let sk = legacy::SecretKey::from_bytes(sk).map_err(|_| {
                    CryptoError::InvalidEncoding {
                        what: "dilithium2 secret key",
                    }
                })?;
                legacy::detached_sign(msg, &sk).as_bytes().to_vec()
            }
        };
        debug_assert_eq!(sig.len(), SIGNATURE_LEN);
        Ok(sig)
    }

    fn verify(&self, pk: &[u8], msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
        if pk.len() != PUBLIC_KEY_LEN || sig.len() != SIGNATURE_LEN {
            return Ok(false);
        }
        let ok = match self.variant {
            Variant::MlDsa44 => {
                let (Ok(pk), Ok(sig)) = (
                    mldsa::PublicKey::from_bytes(pk),
                    mldsa::DetachedSignature::from_bytes(sig),
                ) else {
                    return Ok(false);
                };
                mldsa::verify_detached_signature(&sig, msg, &pk).is_ok()
            }
            Variant::Dilithium2 => {
                let (Ok(pk), Ok(sig)) = (
                    legacy::PublicKey::from_bytes(pk),
                    legacy::DetachedSignature::from_bytes(sig),
                ) else {
                    return Ok(false);
                };
                legacy::verify_detached_signature(&sig, msg, &pk).is_ok()
            }
        };
        if ok {
            Ok(true)
        } else {
            Err(CryptoError::VerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_upstream() {
        assert_eq!(mldsa::public_key_bytes(), PUBLIC_KEY_LEN);
        assert_eq!(mldsa::secret_key_bytes(), SECRET_KEY_LEN);
        assert_eq!(mldsa::signature_bytes(), SIGNATURE_LEN);
        assert_eq!(legacy::public_key_bytes(), PUBLIC_KEY_LEN);
        assert_eq!(legacy::secret_key_bytes(), SECRET_KEY_LEN);
        assert_eq!(legacy::signature_bytes(), SIGNATURE_LEN);
    }

    #[test]
    fn default_variant_is_mldsa44() {
        assert_eq!(Dilithium2Scheme::default().variant(), Variant::MlDsa44);
        assert_eq!(
            super::super::scheme(Algorithm::Dilithium2).backend(),
            "pqcrypto-mldsa/PQClean-clean"
        );
    }

    #[test]
    fn roundtrip_both_variants() {
        for variant in [Variant::MlDsa44, Variant::Dilithium2] {
            let scheme = Dilithium2Scheme::new(variant);
            let kp = scheme.keygen().unwrap();
            assert_eq!(kp.pk.len(), PUBLIC_KEY_LEN);
            assert_eq!(kp.sk.len(), SECRET_KEY_LEN);

            let msg = [0x77u8; 32];
            let sig = scheme.sign(kp.sk.as_bytes(), &msg).unwrap();
            assert_eq!(sig.len(), SIGNATURE_LEN);
            assert_eq!(scheme.verify(&kp.pk, &msg, &sig).unwrap(), true);

            // Tampered message / signature fail.
            assert!(scheme.verify(&kp.pk, &[0x78u8; 32], &sig).is_err());
            let mut bad = sig.clone();
            bad[100] ^= 0x01;
            assert!(scheme.verify(&kp.pk, &msg, &bad).is_err());
        }
    }

    /// ML-DSA-44 and legacy Dilithium2 share sizes but not bytes: cross
    /// verification must fail. (This is why the variant is explicit rather
    /// than silently interchangeable.)
    #[test]
    fn variants_do_not_cross_verify() {
        let mldsa = Dilithium2Scheme::new(Variant::MlDsa44);
        let legacy = Dilithium2Scheme::legacy();
        let msg = b"dilithium cross check";

        let kp_m = mldsa.keygen().unwrap();
        let sig_m = mldsa.sign(kp_m.sk.as_bytes(), msg).unwrap();
        // Same byte lengths, so this reaches the primitive and must fail.
        assert!(legacy.verify(&kp_m.pk, msg, &sig_m).is_err());

        let kp_l = legacy.keygen().unwrap();
        let sig_l = legacy.sign(kp_l.sk.as_bytes(), msg).unwrap();
        assert!(mldsa.verify(&kp_l.pk, msg, &sig_l).is_err());
    }

    #[test]
    fn malformed_inputs_are_false() {
        let scheme = Dilithium2Scheme::default();
        let msg = [0u8; 32];
        assert_eq!(
            scheme
                .verify(&[0u8; 100], &msg, &[0u8; SIGNATURE_LEN])
                .unwrap(),
            false
        );
        assert_eq!(
            scheme
                .verify(&[0u8; PUBLIC_KEY_LEN], &msg, &[0u8; 100])
                .unwrap(),
            false
        );
        assert!(scheme.sign(&[0u8; 100], &msg).is_err());
    }
}

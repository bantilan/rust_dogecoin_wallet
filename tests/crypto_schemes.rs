//! Stage 5 integration tests: keygen / sign / verify per algorithm.
//!
//! Covers ECDSA + Falcon-512 + Dilithium2 roundtrips, invalid-signature
//! rejection (tampered bytes, wrong message, wrong key, malformed lengths),
//! Raccoon-G-44 availability gating, and size pins against the upstream
//! wire formats (libdogecoin 0.1.5-dev @ bf3f9df research). Pure offline.

use rust_dogecoin_wallet::crypto::{self, Algorithm, CryptoError, SignatureScheme, ALL_ALGORITHMS};

fn tamper(mut bytes: Vec<u8>) -> Vec<u8> {
    assert!(!bytes.is_empty());
    let i = bytes.len() / 2;
    bytes[i] ^= 0x01;
    bytes
}

/// Rejection means "not valid": either `Ok(false)` (malformed input) or
/// `Err(VerificationFailed)` (well-formed but wrong). Both are safe outcomes.
fn assert_rejected(r: Result<bool, CryptoError>) {
    assert!(
        !matches!(r, Ok(true)),
        "invalid signature was accepted: {r:?}"
    );
}

#[test]
fn factory_covers_all_algorithms() {
    assert_eq!(ALL_ALGORITHMS.len(), 4);
    for a in ALL_ALGORITHMS {
        let s = crypto::scheme(a);
        assert_eq!(s.algorithm(), a);
        assert!(!s.backend().is_empty());
        assert_eq!(Algorithm::parse(a.name()), Some(a));
    }
    assert!(crypto::scheme_by_name("bogus-algo").is_err());
    assert!(crypto::scheme_by_name("falcon512").is_ok());
}

#[test]
fn ecdsa_keygen_sign_verify_roundtrip() {
    let s = crypto::scheme(Algorithm::Ecdsa);
    assert!(s.is_available());
    assert_eq!(s.public_key_len(), 33);
    assert_eq!(s.secret_key_len(), 32);
    assert_eq!(s.signature_len_exact(), None); // DER is variable-length
    assert_eq!(s.signature_len_max(), 73);

    let kp = s.keygen().unwrap();
    assert_eq!(kp.pk.len(), 33);
    assert_eq!(kp.sk.len(), 32);
    assert!(kp.pk[0] == 0x02 || kp.pk[0] == 0x03);

    let digest = [0x42u8; 32];
    let sig = s.sign(kp.sk.as_bytes(), &digest).unwrap();
    assert!((8..=73).contains(&sig.len()));
    assert_eq!(s.verify(&kp.pk, &digest, &sig), Ok(true));
}

#[test]
fn ecdsa_rfc6979_deterministic() {
    let s = crypto::scheme(Algorithm::Ecdsa);
    let kp = s.keygen().unwrap();
    let digest = [0x11u8; 32];
    let a = s.sign(kp.sk.as_bytes(), &digest).unwrap();
    let b = s.sign(kp.sk.as_bytes(), &digest).unwrap();
    assert_eq!(a, b, "RFC 6979 signatures must be byte-identical");
}

#[test]
fn ecdsa_rejects_invalid_signatures() {
    let s = crypto::scheme(Algorithm::Ecdsa);
    let kp = s.keygen().unwrap();
    let other = s.keygen().unwrap();
    let digest = [0x42u8; 32];
    let sig = s.sign(kp.sk.as_bytes(), &digest).unwrap();

    // Tampered signature bytes.
    assert_rejected(s.verify(&kp.pk, &digest, &tamper(sig.clone())));
    // Wrong message.
    assert_rejected(s.verify(&kp.pk, &[0x43u8; 32], &sig));
    // Wrong key.
    assert_rejected(s.verify(&other.pk, &digest, &sig));
    // Malformed inputs are Ok(false), never a panic.
    assert_eq!(s.verify(&[0x02u8; 10], &digest, &sig), Ok(false));
    assert_eq!(s.verify(&kp.pk, &digest, &[]), Ok(false));
    assert_eq!(s.verify(&kp.pk, &[0x01u8; 31], &sig), Ok(false));
    // Non-32-byte digests cannot be signed.
    assert!(s.sign(kp.sk.as_bytes(), &[0x01u8; 31]).is_err());
    // Bad secret keys rejected at sign time.
    assert!(s.sign(&[0x01u8; 31], &digest).is_err());
    assert!(s.sign(&[0x00u8; 32], &digest).is_err()); // zero scalar
}

#[test]
fn ecdsa_der_compact_encodings_roundtrip() {
    use rust_dogecoin_wallet::crypto::ecdsa;
    let s = crypto::scheme(Algorithm::Ecdsa);
    let kp = s.keygen().unwrap();
    let digest = [0x77u8; 32];
    let full = ecdsa::sign_digest(kp.sk.as_bytes(), &digest).unwrap();
    assert_eq!(full.compact.len(), 64);
    // DER -> compact -> DER preserves verification.
    let compact = ecdsa::der_to_compact(&full.der).unwrap();
    assert_eq!(compact, full.compact);
    let der2 = ecdsa::compact_to_der(&compact).unwrap();
    assert_eq!(s.verify(&kp.pk, &digest, &der2), Ok(true));
    // Compact form also verifies directly through the trait.
    assert_eq!(s.verify(&kp.pk, &digest, &compact), Ok(true));
    // SEC2 generator check: sk=1 -> known compressed key.
    let mut one = [0u8; 32];
    one[31] = 1;
    let g = ecdsa::public_compressed_from_secret(&one).unwrap();
    assert_eq!(
        hex::encode(g),
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
    );
}

#[test]
fn falcon512_keygen_sign_verify_roundtrip() {
    let s = crypto::scheme(Algorithm::Falcon512);
    assert!(s.is_available());
    assert_eq!(s.public_key_len(), 897);
    assert_eq!(s.secret_key_len(), 1281);
    assert_eq!(s.signature_len_exact(), None); // variable-length
    assert_eq!(s.signature_len_max(), 752);

    let kp = s.keygen().unwrap();
    assert_eq!(kp.pk.len(), 897);
    assert_eq!(kp.sk.len(), 1281);
    // 32-byte sighash (the real message), empty, and 1 KiB messages.
    for msg in [&[0x99u8; 32][..], &[][..], &vec![0xABu8; 1024][..]] {
        let sig = s.sign(kp.sk.as_bytes(), msg).unwrap();
        assert!(!sig.is_empty() && sig.len() <= 752, "sig len {}", sig.len());
        assert_eq!(s.verify(&kp.pk, msg, &sig), Ok(true));
    }
}

#[test]
fn falcon512_rejects_invalid_signatures() {
    let s = crypto::scheme(Algorithm::Falcon512);
    let kp = s.keygen().unwrap();
    let other = s.keygen().unwrap();
    let msg = [0x99u8; 32];
    let sig = s.sign(kp.sk.as_bytes(), &msg).unwrap();

    assert_rejected(s.verify(&kp.pk, &msg, &tamper(sig.clone())));
    assert_rejected(s.verify(&kp.pk, &[0x98u8; 32], &sig));
    assert_rejected(s.verify(&other.pk, &msg, &sig));
    // Malformed lengths.
    assert_eq!(s.verify(&[0u8; 100], &msg, &sig), Ok(false));
    assert_eq!(s.verify(&kp.pk, &msg, &[]), Ok(false));
    assert_eq!(s.verify(&kp.pk, &msg, &vec![0u8; 753]), Ok(false));
    // Bad secret key length at sign time.
    assert!(s.sign(&[0u8; 100], &msg).is_err());
}

#[test]
fn dilithium2_keygen_sign_verify_roundtrip() {
    let s = crypto::scheme(Algorithm::Dilithium2);
    assert!(s.is_available());
    assert_eq!(s.public_key_len(), 1312);
    assert_eq!(s.secret_key_len(), 2560);
    assert_eq!(s.signature_len_exact(), Some(2420));
    assert_eq!(s.signature_len_max(), 2420);

    let kp = s.keygen().unwrap();
    assert_eq!(kp.pk.len(), 1312);
    assert_eq!(kp.sk.len(), 2560);
    let msg = [0x55u8; 32];
    let sig = s.sign(kp.sk.as_bytes(), &msg).unwrap();
    assert_eq!(sig.len(), 2420);
    assert_eq!(s.verify(&kp.pk, &msg, &sig), Ok(true));
}

#[test]
fn dilithium2_rejects_invalid_signatures() {
    let s = crypto::scheme(Algorithm::Dilithium2);
    let kp = s.keygen().unwrap();
    let other = s.keygen().unwrap();
    let msg = [0x55u8; 32];
    let sig = s.sign(kp.sk.as_bytes(), &msg).unwrap();

    assert_rejected(s.verify(&kp.pk, &msg, &tamper(sig.clone())));
    assert_rejected(s.verify(&kp.pk, &[0x54u8; 32], &sig));
    assert_rejected(s.verify(&other.pk, &msg, &sig));
    assert_eq!(s.verify(&[0u8; 100], &msg, &sig), Ok(false));
    assert_eq!(s.verify(&kp.pk, &msg, &sig[..100]), Ok(false));
}

#[test]
fn dilithium2_modern_and_legacy_variants_do_not_cross_verify() {
    use rust_dogecoin_wallet::crypto::dilithium::Dilithium2Scheme;
    let modern = crypto::scheme(Algorithm::Dilithium2);
    let legacy = Dilithium2Scheme::legacy();
    let msg = [0x5Au8; 32];

    let kp_m = modern.keygen().unwrap();
    let sig_m = modern.sign(kp_m.sk.as_bytes(), &msg).unwrap();
    assert_rejected(legacy.verify(&kp_m.pk, &msg, &sig_m));

    let kp_l = legacy.keygen().unwrap();
    let sig_l = legacy.sign(kp_l.sk.as_bytes(), &msg).unwrap();
    assert_eq!(sig_l.len(), 2420);
    assert_rejected(modern.verify(&kp_l.pk, &msg, &sig_l));
}

#[test]
fn raccoong44_size_pins_and_availability_gate() {
    use rust_dogecoin_wallet::crypto::raccoon;
    // Wire-size pins from the pinned libdogecoin in-tree port.
    assert_eq!(raccoon::PUBLIC_KEY_LEN, 16144);
    assert_eq!(raccoon::SECRET_KEY_LEN, 32272);
    assert_eq!(raccoon::SIGNATURE_LEN, 20768);

    let s = crypto::scheme(Algorithm::RaccoonG44);
    assert_eq!(s.public_key_len(), 16144);
    assert_eq!(s.secret_key_len(), 32272);
    assert_eq!(s.signature_len_exact(), Some(20768));
    if raccoon::linked() {
        assert!(s.is_available());
        let kp = s.keygen().unwrap();
        let msg = [0x01u8; 32];
        let sig = s.sign(kp.sk.as_bytes(), &msg).unwrap();
        assert_eq!(s.verify(&kp.pk, &msg, &sig), Ok(true));
    } else {
        assert!(!s.is_available());
        assert!(matches!(s.keygen(), Err(CryptoError::Unavailable(_))));
        assert!(matches!(
            s.sign(&vec![0u8; 32272], &[0u8; 32]),
            Err(CryptoError::Unavailable(_))
        ));
        // HD length validation runs before the availability gate.
        assert!(raccoon::hd_derive_priv(&[], &[], &[], 0, false).is_err());
    }
}

#[test]
fn secret_bytes_debug_never_leaks() {
    use rust_dogecoin_wallet::crypto::SecretBytes;
    for a in [
        Algorithm::Ecdsa,
        Algorithm::Falcon512,
        Algorithm::Dilithium2,
    ] {
        let kp = crypto::scheme(a).keygen().unwrap();
        let dbg = format!("{:?}", kp.sk);
        assert!(!dbg.contains(&hex::encode(kp.sk.as_bytes())));
        assert!(dbg.contains(&kp.sk.len().to_string()));
    }
    let s = SecretBytes::new(vec![0xAA; 32]);
    assert!(!format!("{s:?}").contains("aa"));
}

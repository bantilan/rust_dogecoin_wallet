//! Stage 5 integration tests: PQ commitment generation / mismatch and the
//! known mainnet OP_RETURN commitment scripts as byte-exact regression
//! vectors. Pure offline: hashing + parsing only, no broadcast.

use rust_dogecoin_wallet::crypto::commitment::{
    build_opreturn, commitment32, parse_opreturn, verify_commitment, COMMIT_LEN,
    OPRETURN_SCRIPT_LEN, TAG_DILITHIUM2, TAG_FALCON512, TAG_RACCOONG44,
};
use rust_dogecoin_wallet::crypto::{self, Algorithm};

// Mainnet OP_RETURN scripts (pinned research, prior result 1).
const FALCON_OPRETURN: &str =
    "6a24464c4331e780b663d19966bc8f4ca355fb61bdf7d6b66885e8a75a212bd368a6fb0dcac2";
const DILITHIUM_OPRETURN: &str =
    "6a2444494c32f8dda582556e73e4abd62f6f69354faebed920100bec13944516ffea226c99ca";
const RACCOON_OPRETURN: &str =
    "6a2452434734ac10a26b7685b020b2dd1f1e4654ab4d8f055bc354ee147bca12dfe44186d084";

#[test]
fn tags_match_libdogecoin_constants() {
    assert_eq!(TAG_FALCON512, b"FLC1");
    assert_eq!(hex::encode(TAG_FALCON512), "464c4331");
    assert_eq!(TAG_DILITHIUM2, b"DIL2");
    assert_eq!(hex::encode(TAG_DILITHIUM2), "44494c32");
    assert_eq!(TAG_RACCOONG44, b"RCG4");
    assert_eq!(hex::encode(TAG_RACCOONG44), "52434734");
    assert_eq!(Algorithm::Falcon512.commit_tag().unwrap(), b"FLC1");
    assert_eq!(Algorithm::Dilithium2.commit_tag().unwrap(), b"DIL2");
    assert_eq!(Algorithm::RaccoonG44.commit_tag().unwrap(), b"RCG4");
    assert_eq!(Algorithm::Ecdsa.commit_tag(), None);
}

#[test]
fn synthetic_commitment_vector_matches_sha256() {
    // Cross-checkable with: python3 -c
    //   "import hashlib; print(hashlib.sha256(bytes(range(32))+b'\xa5'*64).hexdigest())"
    let pk: Vec<u8> = (0u8..32).collect();
    let sig = vec![0xa5u8; 64];
    assert_eq!(
        hex::encode(commitment32(&pk, &sig)),
        "942fa4a6f38b2e53c7680e97a5ce51c2465e6d2c9e9d79ce9c9db9a51bdbafe1"
    );
    let mut expected = [0u8; COMMIT_LEN];
    hex::decode_to_slice(
        "942fa4a6f38b2e53c7680e97a5ce51c2465e6d2c9e9d79ce9c9db9a51bdbafe1",
        &mut expected,
    )
    .unwrap();
    assert!(verify_commitment(&pk, &sig, &expected));
}

#[test]
fn commitment_mismatch_on_any_byte_change() {
    let pk: Vec<u8> = (0u8..32).collect();
    let sig = vec![0xa5u8; 64];
    let commit = commitment32(&pk, &sig);
    let mut bad_sig = sig.clone();
    bad_sig[0] ^= 0x01;
    assert!(!verify_commitment(&pk, &bad_sig, &commit));
    let mut bad_pk = pk.clone();
    bad_pk[31] ^= 0x01;
    assert!(!verify_commitment(&bad_pk, &sig, &commit));
    let mut bad_commit = commit;
    bad_commit[0] ^= 0x01;
    assert!(!verify_commitment(&pk, &sig, &bad_commit));
}

#[test]
fn opreturn_build_parse_roundtrip_per_pq_algorithm() {
    for algo in [
        Algorithm::Falcon512,
        Algorithm::Dilithium2,
        Algorithm::RaccoonG44,
    ] {
        let commit = [0x3Cu8; COMMIT_LEN];
        let script = build_opreturn(algo, &commit).unwrap();
        assert_eq!(script.len(), OPRETURN_SCRIPT_LEN);
        assert_eq!(&script[0..2], &[0x6a, 0x24]);
        let (back_algo, back_commit) = parse_opreturn(&script).unwrap();
        assert_eq!(back_algo, algo);
        assert_eq!(back_commit, commit);
    }
    // ECDSA has no PQ commitment.
    assert!(build_opreturn(Algorithm::Ecdsa, &[0u8; COMMIT_LEN]).is_err());
}

#[test]
fn mainnet_commitment_scripts_parse_and_rebuild_exactly() {
    for (hex_script, want_algo, want_commit) in [
        (
            FALCON_OPRETURN,
            Algorithm::Falcon512,
            "e780b663d19966bc8f4ca355fb61bdf7d6b66885e8a75a212bd368a6fb0dcac2",
        ),
        (
            DILITHIUM_OPRETURN,
            Algorithm::Dilithium2,
            "f8dda582556e73e4abd62f6f69354faebed920100bec13944516ffea226c99ca",
        ),
        (
            RACCOON_OPRETURN,
            Algorithm::RaccoonG44,
            "ac10a26b7685b020b2dd1f1e4654ab4d8f055bc354ee147bca12dfe44186d084",
        ),
    ] {
        let script = hex::decode(hex_script).unwrap();
        let (algo, commit) = parse_opreturn(&script).unwrap();
        assert_eq!(algo, want_algo);
        assert_eq!(hex::encode(commit), want_commit);
        assert_eq!(
            build_opreturn(algo, &commit).unwrap().as_slice(),
            script.as_slice(),
            "byte-exact rebuild failed for {algo}"
        );
    }
}

#[test]
fn non_canonical_commitment_scripts_rejected() {
    assert!(parse_opreturn(&[]).is_err());
    assert!(parse_opreturn(&[0x6au8; 37]).is_err());
    assert!(parse_opreturn(&[0x6au8; 39]).is_err());
    // Wrong push opcode (push-32 instead of push-36).
    let mut bad = [0u8; OPRETURN_SCRIPT_LEN];
    bad[0] = 0x6a;
    bad[1] = 0x20;
    assert!(parse_opreturn(&bad).is_err());
    // Not OP_RETURN at all.
    let mut bad = build_opreturn(Algorithm::Falcon512, &[0x01; COMMIT_LEN]).unwrap();
    bad[0] = 0x76;
    assert!(parse_opreturn(&bad).is_err());
    // Unknown tag, otherwise well-formed.
    let mut bad = build_opreturn(Algorithm::Falcon512, &[0x01; COMMIT_LEN]).unwrap();
    bad[2..6].copy_from_slice(b"ZZZ9");
    assert!(parse_opreturn(&bad).is_err());
    // Trailing byte past the canonical 38.
    let mut trailing = build_opreturn(Algorithm::Dilithium2, &[0x02; COMMIT_LEN])
        .unwrap()
        .to_vec();
    trailing.push(0x00);
    assert!(parse_opreturn(&trailing).is_err());
}

#[test]
fn end_to_end_sign_then_commit_per_available_scheme() {
    for algo in [Algorithm::Falcon512, Algorithm::Dilithium2] {
        let scheme = crypto::scheme(algo);
        assert!(scheme.is_available());
        let kp = scheme.keygen().unwrap();
        let msg = [0x99u8; 32]; // a sighash32 in real flows
        let sig = scheme.sign(kp.sk.as_bytes(), &msg).unwrap();
        let commit = commitment32(&kp.pk, &sig);
        let script = build_opreturn(algo, &commit).unwrap();
        let (back_algo, back_commit) = parse_opreturn(&script).unwrap();
        assert_eq!(back_algo, algo);
        assert!(verify_commitment(&kp.pk, &sig, &back_commit));
    }
}

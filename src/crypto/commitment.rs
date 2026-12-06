//! PQ commitment: `commitment32 = SHA256(pk_bytes || sig_bytes)`.
//!
//! All three PQ schemes commit identically (libdogecoin
//! `dogecoin_{falcon512,dilithium2,raccoong44}_commit_bytes`). The commitment
//! rides in a canonical OP_RETURN output:
//!
//! ```text
//! 0x6a 0x24 <4-byte TAG> <32-byte commitment>   (exactly 38 bytes)
//! ```
//!
//! Tags: `FLC1 = 464c4331`, `DIL2 = 44494c32`, `RCG4 = 52434734`.
//! Anything else (wrong opcode/push length, trailing bytes, unknown tag) is
//! non-canonical and rejected by [`parse_opreturn`].
//!
//! Full `FULL = pk || sig` bytes stay off-chain except in carrier mode
//! (chunked into P2SH outputs; Stage 3 transaction code).

use sha2::{Digest, Sha256};

use super::{Algorithm, CryptoError};

pub const COMMIT_LEN: usize = 32;
pub const TAG_LEN: usize = 4;
/// OP_RETURN + PUSHDATA(36).
pub const OPRETURN_PREFIX: [u8; 2] = [0x6a, 0x24];
/// Total script length: 2 + 4 + 32.
pub const OPRETURN_SCRIPT_LEN: usize = 38;

pub const TAG_FALCON512: &[u8; 4] = b"FLC1";
pub const TAG_DILITHIUM2: &[u8; 4] = b"DIL2";
pub const TAG_RACCOONG44: &[u8; 4] = b"RCG4";

/// `SHA256(pk || sig)` — the commitment for every PQ scheme.
pub fn commitment32(pk: &[u8], sig: &[u8]) -> [u8; COMMIT_LEN] {
    let mut h = Sha256::new();
    h.update(pk);
    h.update(sig);
    h.finalize().into()
}

/// Build the canonical 38-byte OP_RETURN script for an algorithm tag.
pub fn build_opreturn(
    algorithm: Algorithm,
    commit: &[u8; COMMIT_LEN],
) -> Result<[u8; OPRETURN_SCRIPT_LEN], CryptoError> {
    let tag = algorithm.commit_tag().ok_or_else(|| {
        CryptoError::UnsupportedAlgorithm("ecdsa has no PQ commitment".to_string())
    })?;
    let mut script = [0u8; OPRETURN_SCRIPT_LEN];
    script[0..2].copy_from_slice(&OPRETURN_PREFIX);
    script[2..6].copy_from_slice(tag);
    script[6..38].copy_from_slice(commit);
    Ok(script)
}

/// Strictly parse a canonical OP_RETURN script into `(algorithm, commitment)`.
/// Rejects wrong length, wrong prefix, and unknown tags.
pub fn parse_opreturn(script: &[u8]) -> Result<(Algorithm, [u8; COMMIT_LEN]), CryptoError> {
    if script.len() != OPRETURN_SCRIPT_LEN {
        return Err(CryptoError::InvalidLength {
            what: "pq commitment script",
            expected: OPRETURN_SCRIPT_LEN.to_string(),
            found: script.len(),
        });
    }
    if script[0..2] != OPRETURN_PREFIX {
        return Err(CryptoError::InvalidEncoding {
            what: "pq commitment prefix (want 6a24)",
        });
    }
    let algorithm = match &script[2..6] {
        b"FLC1" => Algorithm::Falcon512,
        b"DIL2" => Algorithm::Dilithium2,
        b"RCG4" => Algorithm::RaccoonG44,
        _ => {
            return Err(CryptoError::InvalidEncoding {
                what: "pq commitment tag",
            });
        }
    };
    let mut commit = [0u8; COMMIT_LEN];
    commit.copy_from_slice(&script[6..38]);
    Ok((algorithm, commit))
}

/// Recompute the commitment and compare against the expected value.
pub fn verify_commitment(pk: &[u8], sig: &[u8], expected: &[u8; COMMIT_LEN]) -> bool {
    &commitment32(pk, sig) == expected
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic vector cross-checked with an independent oracle
    /// (`python3 -c hashlib.sha256`, not this crate's sha2 path):
    /// pk = 0x00..0x1f, sig = 64 x 0xa5.
    #[test]
    fn synthetic_vector_matches_independent_sha256() {
        let pk: Vec<u8> = (0u8..32).collect();
        let sig = vec![0xa5u8; 64];
        let got = hex::encode(commitment32(&pk, &sig));
        assert_eq!(
            got,
            "942fa4a6f38b2e53c7680e97a5ce51c2465e6d2c9e9d79ce9c9db9a51bdbafe1"
        );
        let mut expected = [0u8; 32];
        hex::decode_to_slice(
            "942fa4a6f38b2e53c7680e97a5ce51c2465e6d2c9e9d79ce9c9db9a51bdbafe1",
            &mut expected,
        )
        .unwrap();
        assert!(verify_commitment(&pk, &sig, &expected));
        assert!(!verify_commitment(&pk, &vec![0xa6u8; 64], &expected));
    }

    /// Real mainnet OP_RETURN scripts (Stage-1 research, prior result 1):
    /// parse must recover the documented tag + commitment, and rebuilding
    /// from the parsed parts must reproduce the exact script bytes.
    #[test]
    fn mainnet_commitment_scripts_parse() {
        // Falcon TX_C f26940… (block 6173895, vout1).
        let falcon = hex::decode(
            "6a24464c4331e780b663d19966bc8f4ca355fb61bdf7d6b66885e8a75a212bd368a6fb0dcac2",
        )
        .unwrap();
        // Dilithium TX_C 822044… (block 6173897, vout1).
        let dilithium = hex::decode(
            "6a2444494c32f8dda582556e73e4abd62f6f69354faebed920100bec13944516ffea226c99ca",
        )
        .unwrap();
        // Raccoon TX_C 094520… (block 6201551).
        let raccoon = hex::decode(
            "6a2452434734ac10a26b7685b020b2dd1f1e4654ab4d8f055bc354ee147bca12dfe44186d084",
        )
        .unwrap();
        for (script, want_algo, want_commit) in [
            (
                falcon,
                Algorithm::Falcon512,
                "e780b663d19966bc8f4ca355fb61bdf7d6b66885e8a75a212bd368a6fb0dcac2",
            ),
            (
                dilithium,
                Algorithm::Dilithium2,
                "f8dda582556e73e4abd62f6f69354faebed920100bec13944516ffea226c99ca",
            ),
            (
                raccoon,
                Algorithm::RaccoonG44,
                "ac10a26b7685b020b2dd1f1e4654ab4d8f055bc354ee147bca12dfe44186d084",
            ),
        ] {
            let (algo, commit) = parse_opreturn(&script).unwrap();
            assert_eq!(algo, want_algo);
            assert_eq!(hex::encode(commit), want_commit);
            assert_eq!(
                build_opreturn(algo, &commit).unwrap().as_slice(),
                script.as_slice()
            );
        }
    }

    #[test]
    fn non_canonical_scripts_rejected() {
        // Wrong length.
        assert!(parse_opreturn(&[0x6au8; 37]).is_err());
        assert!(parse_opreturn(&[0x6au8; 39]).is_err());
        assert!(parse_opreturn(&[]).is_err());
        // Wrong prefix.
        let mut bad = [0u8; 38];
        bad[0] = 0x6a;
        bad[1] = 0x20; // push-32 instead of push-36
        assert!(parse_opreturn(&bad).is_err());
        // Unknown tag, otherwise well-formed.
        let mut bad = build_opreturn(Algorithm::Falcon512, &[0x01; 32]).unwrap();
        bad[2..6].copy_from_slice(b"ZZZ9");
        assert!(parse_opreturn(&bad).is_err());
        // ECDSA has no commitment script.
        assert!(build_opreturn(Algorithm::Ecdsa, &[0u8; 32]).is_err());
    }

    #[test]
    fn end_to_end_sign_then_commit() {
        // Falcon keygen -> sign -> commit -> OP_RETURN -> parse roundtrip.
        let scheme = super::super::scheme(Algorithm::Falcon512);
        let kp = scheme.keygen().unwrap();
        let msg = [0x99u8; 32];
        let sig = scheme.sign(kp.sk.as_bytes(), &msg).unwrap();
        let commit = commitment32(&kp.pk, &sig);
        let script = build_opreturn(Algorithm::Falcon512, &commit).unwrap();
        let (algo, back) = parse_opreturn(&script).unwrap();
        assert_eq!(algo, Algorithm::Falcon512);
        assert!(verify_commitment(&kp.pk, &sig, &back));
    }
}

//! PQ commitment/reveal verification with eight explicit statuses.
//!
//! Commitment-only path: recompute `SHA256(pk || sig)` and compare against the
//! TX_C OP_RETURN. Full-reveal path: parse TX_R carrier inputs, reassemble
//! `FULL = pk || sig`, recommit-match the OP_RETURN, rebuild TX_BASE
//! (strip OP_RETURN + carrier outs, restore carrier value to output 0),
//! recompute `sighash32(TX_BASE, input 0)` and PQ-verify.
//!
//! [`VerificationStatus`] has exactly eight variants; every outcome maps to
//! one of them, and [`VerificationReport`] carries the supporting detail.

use std::fmt;

use crate::carrier::{parse_part_scriptsig, reassemble};
use crate::crypto::{commitment, Algorithm};
use crate::transaction::commit::reconstruct_tx_base;
use crate::transaction::sighash::{sighash32, SIGHASH_ALL};
use crate::transaction::TxTemplate;

/// The eight verification outcomes. Stable `code()`s 0–7 for APIs/exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerificationStatus {
    /// Could not evaluate (missing data or crypto backend unavailable).
    Unknown = 0,
    /// TX_C carries no canonical PQ OP_RETURN at all.
    CommitmentMissing = 1,
    /// Commitment-only check passed: `SHA256(pk||sig)` matches OP_RETURN.
    CommitmentMatch = 2,
    /// An OP_RETURN commitment exists but does not match `SHA256(pk||sig)`.
    CommitmentMismatch = 3,
    /// TX_R found but the carrier part set is incomplete or inconsistent.
    RevealPartial = 4,
    /// FULL reassembled and split into pk/sig, but PQ-verify not yet run.
    RevealComplete = 5,
    /// Full chain green: recommit match + sighash32 + PQ signature valid.
    FullyVerified = 6,
    /// Definitive failure: bad PQ signature, sighash mismatch, malformed tx.
    Failed = 7,
}

impl VerificationStatus {
    pub fn code(self) -> u8 {
        self as u8
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::CommitmentMissing => "commitment-missing",
            Self::CommitmentMatch => "commitment-match",
            Self::CommitmentMismatch => "commitment-mismatch",
            Self::RevealPartial => "reveal-partial",
            Self::RevealComplete => "reveal-complete",
            Self::FullyVerified => "fully-verified",
            Self::Failed => "failed",
        }
    }

    /// True for the two success outcomes.
    pub fn is_success(self) -> bool {
        matches!(self, Self::CommitmentMatch | Self::FullyVerified)
    }
}

impl fmt::Display for VerificationStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Outcome + supporting detail (lengths and hex digests only — never keys).
#[derive(Debug, Clone)]
pub struct VerificationReport {
    pub status: VerificationStatus,
    pub detail: String,
    pub algorithm: Option<Algorithm>,
    pub pk_len: Option<usize>,
    pub sig_len: Option<usize>,
    pub sighash_hex: Option<String>,
}

impl VerificationReport {
    fn new(status: VerificationStatus, detail: impl Into<String>) -> Self {
        Self {
            status,
            detail: detail.into(),
            algorithm: None,
            pk_len: None,
            sig_len: None,
            sighash_hex: None,
        }
    }
}

/// Commitment-only verification: find TX_C's OP_RETURN and compare it against
/// `SHA256(pk || sig)` for the expected `algorithm`.
pub fn verify_commitment_only(
    txc: &TxTemplate,
    algorithm: Algorithm,
    pk: &[u8],
    sig: &[u8],
) -> VerificationReport {
    if !algorithm.is_pq() {
        return VerificationReport::new(
            VerificationStatus::Failed,
            "commitment verification needs a PQ algorithm",
        );
    }
    let mut found = 0;
    let mut parsed = None;
    for o in &txc.vout {
        if o.script_pubkey.len() == commitment::OPRETURN_SCRIPT_LEN
            && o.script_pubkey.starts_with(&commitment::OPRETURN_PREFIX)
        {
            found += 1;
            parsed = commitment::parse_opreturn(&o.script_pubkey).ok();
        }
    }
    if found == 0 {
        return VerificationReport::new(
            VerificationStatus::CommitmentMissing,
            "TX_C has no PQ OP_RETURN output",
        );
    }
    let Some((tag_algo, commit)) = parsed else {
        return VerificationReport::new(
            VerificationStatus::Failed,
            "TX_C OP_RETURN is non-canonical",
        );
    };
    if tag_algo != algorithm {
        return VerificationReport::new(
            VerificationStatus::CommitmentMismatch,
            format!("OP_RETURN tag is {tag_algo}, expected {algorithm}"),
        );
    }
    let mut report =
        VerificationReport::new(VerificationStatus::CommitmentMatch, "commitment matches");
    report.algorithm = Some(algorithm);
    report.pk_len = Some(pk.len());
    report.sig_len = Some(sig.len());
    if commitment::verify_commitment(pk, sig, &commit) {
        report
    } else {
        report.status = VerificationStatus::CommitmentMismatch;
        report.detail = "SHA256(pk||sig) != OP_RETURN commitment".to_string();
        report
    }
}

/// Full-reveal verification (TX_C + TX_R + input-0 spent script).
/// `carrier_total_koinu` is the summed TX_C carrier-output value (restored to
/// output 0 during TX_BASE reconstruction).
pub fn verify_full_reveal(
    txc: &TxTemplate,
    txr: &TxTemplate,
    algorithm: Algorithm,
    input0_spk: &[u8],
    carrier_total_koinu: i64,
) -> VerificationReport {
    if !algorithm.is_pq() {
        return VerificationReport::new(
            VerificationStatus::Failed,
            "reveal verification needs a PQ algorithm",
        );
    }
    let scheme = crate::crypto::scheme(algorithm);
    if !scheme.is_available() {
        return VerificationReport::new(
            VerificationStatus::Unknown,
            format!("{algorithm} backend unavailable in this build (needs native lib)"),
        );
    }
    // 1. Parse carrier parts from every TX_R input; skip non-carrier inputs
    // (a reveal may carry extra inputs in future shapes — today: none).
    let mut parts = Vec::new();
    for vin in &txr.vin {
        match parse_part_scriptsig(&vin.script_sig) {
            Ok(p) => {
                if p.algorithm != algorithm {
                    return VerificationReport::new(
                        VerificationStatus::Failed,
                        format!("TX_R mixes carrier tag {} with {algorithm}", p.algorithm),
                    );
                }
                parts.push(p);
            }
            Err(_) => {
                return VerificationReport::new(
                    VerificationStatus::Failed,
                    "TX_R input is not a carrier part scriptSig",
                );
            }
        }
    }
    // 2. Reassemble FULL -> (pk, sig).
    let (pk, sig) = match reassemble(&parts) {
        Ok(pair) => pair,
        Err(e) => {
            return VerificationReport::new(
                VerificationStatus::RevealPartial,
                format!("carrier reassembly incomplete: {e}"),
            )
        }
    };
    // 3. TX_BASE reconstruction + OP_RETURN recommit match.
    let (base, tag_algo, commit) = match reconstruct_tx_base(txc, carrier_total_koinu) {
        Ok(t) => t,
        Err(e) => {
            return VerificationReport::new(
                VerificationStatus::Failed,
                format!("TX_BASE reconstruction failed: {e}"),
            )
        }
    };
    if tag_algo != algorithm {
        return VerificationReport::new(
            VerificationStatus::Failed,
            format!("TX_C tag is {tag_algo}, expected {algorithm}"),
        );
    }
    if !commitment::verify_commitment(&pk, &sig, &commit) {
        let mut r = VerificationReport::new(
            VerificationStatus::CommitmentMismatch,
            "reassembled SHA256(pk||sig) != OP_RETURN commitment",
        );
        r.algorithm = Some(algorithm);
        r.pk_len = Some(pk.len());
        r.sig_len = Some(sig.len());
        return r;
    }
    // 4. Sighash over the REBUILT base + PQ verify.
    let sighash = match sighash32(&base, 0, input0_spk, SIGHASH_ALL) {
        Ok(h) => h,
        Err(e) => {
            return VerificationReport::new(
                VerificationStatus::Failed,
                format!("sighash over rebuilt TX_BASE failed: {e}"),
            )
        }
    };
    let mut report = VerificationReport::new(VerificationStatus::RevealComplete, "reassembled");
    report.algorithm = Some(algorithm);
    report.pk_len = Some(pk.len());
    report.sig_len = Some(sig.len());
    report.sighash_hex = Some(hex::encode(sighash));
    match scheme.verify(&pk, &sighash, &sig) {
        Ok(true) => {
            report.status = VerificationStatus::FullyVerified;
            report.detail = "sighash + PQ signature valid; commitment matches".to_string();
        }
        Ok(false) => {
            report.status = VerificationStatus::Failed;
            report.detail = "PQ public key or signature malformed".to_string();
        }
        Err(_) => {
            report.status = VerificationStatus::Failed;
            report.detail = "PQ signature invalid over rebuilt sighash".to_string();
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::commit::build_and_sign_commit_tx;
    use crate::transaction::reveal::build_reveal_tx;
    use crate::transaction::{TxIn, TxOut, TxTemplate};
    use crate::wallet::{hash160, p2pkh_script};

    fn base_and_key() -> (TxTemplate, Vec<u8>, [u8; 32]) {
        let sk = [0x0Du8; 32];
        let pk = crate::crypto::ecdsa::public_compressed_from_secret(&sk).unwrap();
        let spk = p2pkh_script(&hash160(&pk));
        let tx = TxTemplate::new(
            vec![TxIn::unsigned([0xE0; 32], 0)],
            vec![TxOut {
                value_koinu: 500_000_000,
                script_pubkey: spk.clone(),
            }],
        );
        (tx, spk, sk)
    }

    /// Full offline TX_C + TX_R roundtrip for a real PQ backend.
    fn full_roundtrip(algorithm: Algorithm, carrier_count: usize) {
        let (base, spk, sk) = base_and_key();
        let scheme = crate::crypto::scheme(algorithm);
        let kp = scheme.keygen().unwrap();
        let sk_bytes = kp.sk.as_bytes().to_vec();
        let (txc, commit, sig) = build_and_sign_commit_tx(
            &base,
            algorithm,
            &kp.pk,
            |m| {
                scheme
                    .sign(&sk_bytes, m)
                    .map_err(crate::transaction::TxError::from)
            },
            &spk,
            &sk,
            carrier_count,
            100_000_000,
        )
        .unwrap();
        // Commitment-only check on TX_C.
        let r = verify_commitment_only(&txc, algorithm, &kp.pk, &sig);
        assert_eq!(
            r.status,
            VerificationStatus::CommitmentMatch,
            "{}",
            r.detail
        );
        assert_eq!(r.algorithm, Some(algorithm));
        // TX_R spends the carrier outputs (vout 2..2+N: base, OP_RETURN, carriers…).
        let txc_txid_serial = {
            let mut b = txc.txid();
            b.reverse();
            b
        };
        let outpoints: Vec<([u8; 32], u32)> = (0..carrier_count)
            .map(|i| (txc_txid_serial, 2 + i as u32))
            .collect();
        let txr = build_reveal_tx(
            algorithm,
            &outpoints,
            &kp.pk,
            &sig,
            spk.clone(),
            100_000_000,
            200_000,
        )
        .unwrap();
        let r = verify_full_reveal(
            &txc,
            &txr,
            algorithm,
            &spk,
            100_000_000 * carrier_count as i64,
        );
        assert_eq!(r.status, VerificationStatus::FullyVerified, "{}", r.detail);
        assert!(r.sighash_hex.unwrap().len() == 64);
        let _ = commit;
    }

    #[test]
    fn falcon_full_reveal_end_to_end() {
        full_roundtrip(Algorithm::Falcon512, 1);
    }

    #[test]
    fn dilithium_full_reveal_end_to_end() {
        full_roundtrip(Algorithm::Dilithium2, 3);
    }

    #[test]
    fn tampered_sig_breaks_commitment() {
        let (base, spk, sk) = base_and_key();
        let scheme = crate::crypto::scheme(Algorithm::Falcon512);
        let kp = scheme.keygen().unwrap();
        let sk_bytes = kp.sk.as_bytes().to_vec();
        let (txc, _, sig) = build_and_sign_commit_tx(
            &base,
            Algorithm::Falcon512,
            &kp.pk,
            |m| {
                scheme
                    .sign(&sk_bytes, m)
                    .map_err(crate::transaction::TxError::from)
            },
            &spk,
            &sk,
            0,
            0,
        )
        .unwrap();
        let mut bad = sig.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 0x01;
        let r = verify_commitment_only(&txc, Algorithm::Falcon512, &kp.pk, &bad);
        assert_eq!(r.status, VerificationStatus::CommitmentMismatch);
    }

    #[test]
    fn missing_opreturn_and_wrong_tag() {
        let (base, _, _) = base_and_key();
        let r = verify_commitment_only(&base, Algorithm::Falcon512, &[1u8; 897], &[2u8; 700]);
        assert_eq!(r.status, VerificationStatus::CommitmentMissing);
        // OP_RETURN for the wrong algorithm.
        let commit = commitment::commitment32(&[1u8; 897], &[2u8; 700]);
        let script = commitment::build_opreturn(Algorithm::Dilithium2, &commit).unwrap();
        let mut txc = base.clone();
        txc.vout.push(TxOut {
            value_koinu: 0,
            script_pubkey: script.to_vec(),
        });
        let r = verify_commitment_only(&txc, Algorithm::Falcon512, &[1u8; 897], &[2u8; 700]);
        assert_eq!(r.status, VerificationStatus::CommitmentMismatch);
    }

    #[test]
    fn raccoon_without_native_lib_is_unknown_not_fake_green() {
        let (base, spk, sk) = base_and_key();
        // Build TX_C bytes manually (no PQ signing needed to reach the gate):
        // verify_full_reveal checks backend availability FIRST.
        let txc = base.clone();
        let txr = TxTemplate::new(vec![TxIn::unsigned([0; 32], 0)], vec![]);
        let r = verify_full_reveal(&txc, &txr, Algorithm::RaccoonG44, &spk, 0);
        if crate::crypto::scheme(Algorithm::RaccoonG44).is_available() {
            // Linked builds proceed to real verification (and fail on the
            // hand-made txs) — never silently pass.
            assert!(!r.status.is_success());
        } else {
            assert_eq!(r.status, VerificationStatus::Unknown);
        }
        let _ = sk;
    }

    #[test]
    fn status_codes_stable() {
        let all = [
            VerificationStatus::Unknown,
            VerificationStatus::CommitmentMissing,
            VerificationStatus::CommitmentMatch,
            VerificationStatus::CommitmentMismatch,
            VerificationStatus::RevealPartial,
            VerificationStatus::RevealComplete,
            VerificationStatus::FullyVerified,
            VerificationStatus::Failed,
        ];
        for (i, s) in all.iter().enumerate() {
            assert_eq!(s.code(), i as u8);
        }
        assert!(VerificationStatus::FullyVerified.is_success());
        assert!(VerificationStatus::CommitmentMatch.is_success());
        assert!(!VerificationStatus::RevealComplete.is_success());
    }
}

//! TX_C (commitment tx) construction + TX_BASE canonical reconstruction.
//!
//! Build order per the pinned research:
//! 1. TX_BASE template exists BEFORE any OP_RETURN/carrier outputs.
//! 2. `message32 = sighash32(TX_BASE, input 0, input-0 P2PKH spk, ALL)`.
//! 3. `sig = PQ_SIGN(sk, message32)`; `commit = SHA256(pk || sig)`.
//! 4. TX_C = TX_BASE + OP_RETURN(`6a24 tag commit`) + N P2SH carrier outputs;
//!    the total carrier value is DEDUCTED from the first output.
//! 5. Final ECDSA `sign_input` over TX_C.
//!
//! Reconstruction (for verifiers): strip OP_RETURN + all carrier-P2SH outputs
//! from TX_C, restore the carrier total to the first output → TX_BASE.
//! This module builds step 4 and inverts it; signing lives in [`sign`].

use super::sign;
use super::{TxError, TxOut, TxTemplate};
use crate::carrier::CARRIER_SPK;
use crate::crypto::{commitment, Algorithm};

/// Build TX_C from a TX_BASE template: deduct `carrier_count × carrier_value`
/// from the first output, append the commitment OP_RETURN, then the carrier
/// outputs. Returns the unsigned TX_C (caller signs inputs) and the OP_RETURN
/// script. `carrier_count == 0` is the commitment-only shape (just OP_RETURN).
pub fn build_commit_tx(
    base: &TxTemplate,
    algorithm: Algorithm,
    commit32: &[u8; 32],
    carrier_count: usize,
    carrier_value_koinu: i64,
) -> Result<(TxTemplate, [u8; 38]), TxError> {
    if !algorithm.is_pq() {
        return Err(TxError::InvalidInput(
            "commit tx needs a PQ algorithm".to_string(),
        ));
    }
    if base.vout.is_empty() {
        return Err(TxError::InvalidInput("TX_BASE has no outputs".to_string()));
    }
    if carrier_value_koinu < 0 {
        return Err(TxError::InvalidInput(
            "carrier value is negative".to_string(),
        ));
    }
    let carrier_total = (carrier_count as i64)
        .checked_mul(carrier_value_koinu)
        .ok_or_else(|| TxError::InvalidInput("carrier total overflows".to_string()))?;
    if base.vout[0].value_koinu < carrier_total {
        return Err(TxError::InsufficientFunds {
            inputs: base.vout[0].value_koinu,
            needed: carrier_total,
        });
    }
    let opreturn = commitment::build_opreturn(algorithm, commit32).map_err(TxError::from)?;
    let mut txc = base.clone();
    txc.vout[0].value_koinu -= carrier_total;
    txc.vout.push(TxOut {
        value_koinu: 0,
        script_pubkey: opreturn.to_vec(),
    });
    for _ in 0..carrier_count {
        txc.vout.push(TxOut {
            value_koinu: carrier_value_koinu,
            script_pubkey: CARRIER_SPK.to_vec(),
        });
    }
    Ok((txc, opreturn))
}

/// End-to-end TX_C helper: sighash the base, PQ-sign, commit, build, then
/// ECDSA-sign input 0 (P2PKH). `input0_spk`/`input0_sk` are the base input's
/// spent script and key. Returns the SIGNED TX_C plus `(commitment, pq_sig)`.
#[allow(clippy::too_many_arguments)]
pub fn build_and_sign_commit_tx(
    base: &TxTemplate,
    algorithm: Algorithm,
    pq_pk: &[u8],
    pq_sign: impl Fn(&[u8; 32]) -> Result<Vec<u8>, TxError>,
    input0_spk: &[u8],
    input0_sk: &[u8],
    carrier_count: usize,
    carrier_value_koinu: i64,
) -> Result<(TxTemplate, [u8; 32], Vec<u8>), TxError> {
    let scheme = crate::crypto::scheme(algorithm);
    if !scheme.is_available() {
        return Err(TxError::Sign(format!(
            "{algorithm} backend unavailable in this build"
        )));
    }
    let message = super::sighash::sighash32(base, 0, input0_spk, super::sighash::SIGHASH_ALL)?;
    let pq_sig = pq_sign(&message)?;
    let commit = commitment::commitment32(pq_pk, &pq_sig);
    let (mut txc, _) =
        build_commit_tx(base, algorithm, &commit, carrier_count, carrier_value_koinu)?;
    sign::sign_p2pkh_input(&mut txc, 0, input0_spk, input0_sk)?;
    Ok((txc, commit, pq_sig))
}

/// Reconstruct TX_BASE from TX_C: drop OP_RETURN + carrier-P2SH outputs and
/// restore `carrier_total` to the first output. Returns the base and the
/// parsed `(algorithm, commitment)` from the OP_RETURN.
pub fn reconstruct_tx_base(
    txc: &TxTemplate,
    carrier_total_koinu: i64,
) -> Result<(TxTemplate, Algorithm, [u8; 32]), TxError> {
    let mut base = txc.clone();
    // Unsigned form: verifiers hash the template, not the witness.
    for vin in &mut base.vin {
        vin.script_sig.clear();
    }
    let mut commit_script: Option<Vec<u8>> = None;
    let mut kept: Vec<TxOut> = Vec::with_capacity(base.vout.len());
    for o in &base.vout {
        if o.script_pubkey.len() == commitment::OPRETURN_SCRIPT_LEN
            && o.script_pubkey.starts_with(&commitment::OPRETURN_PREFIX)
        {
            if commit_script.is_some() {
                return Err(TxError::Malformed(
                    "TX_C has multiple OP_RETURN outputs".to_string(),
                ));
            }
            commit_script = Some(o.script_pubkey.clone());
        } else if o.script_pubkey.as_slice() == CARRIER_SPK {
            // Carrier output: dropped, value restored below.
        } else {
            kept.push(o.clone());
        }
    }
    let script = commit_script
        .ok_or_else(|| TxError::Malformed("TX_C has no OP_RETURN output".to_string()))?;
    let (algorithm, commit) =
        commitment::parse_opreturn(&script).map_err(|e| TxError::Malformed(e.to_string()))?;
    if kept.is_empty() {
        return Err(TxError::Malformed(
            "TX_C has no non-carrier outputs".to_string(),
        ));
    }
    kept[0].value_koinu = kept[0]
        .value_koinu
        .checked_add(carrier_total_koinu)
        .ok_or_else(|| TxError::Malformed("carrier restore overflows".to_string()))?;
    base.vout = kept;
    Ok((base, algorithm, commit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SecretBytes;
    use crate::transaction::{TxIn, TxOut};
    use crate::wallet::{hash160, p2pkh_script};

    fn base_fixture() -> (TxTemplate, Vec<u8>, [u8; 32]) {
        let sk = [0x0Bu8; 32];
        let pk = crate::crypto::ecdsa::public_compressed_from_secret(&sk).unwrap();
        let spk = p2pkh_script(&hash160(&pk));
        let tx = TxTemplate::new(
            vec![TxIn::unsigned([0xD0; 32], 0)],
            vec![TxOut {
                value_koinu: 500_000_000,
                script_pubkey: spk.clone(),
            }],
        );
        (tx, spk, sk)
    }

    #[test]
    fn commit_only_shape_and_reconstruction() {
        let (base, spk, sk) = base_fixture();
        let scheme = crate::crypto::scheme(Algorithm::Falcon512);
        let kp = scheme.keygen().unwrap();
        let sk_bytes = kp.sk.as_bytes().to_vec();
        let (txc, commit, sig) = build_and_sign_commit_tx(
            &base,
            Algorithm::Falcon512,
            &kp.pk,
            |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
            &spk,
            &sk,
            0,
            0,
        )
        .unwrap();
        // TX_C = base output + OP_RETURN; value untouched (no carriers).
        assert_eq!(txc.vout.len(), 2);
        assert_eq!(txc.vout[0].value_koinu, 500_000_000);
        assert!(sign::verify_p2pkh_input(&txc, 0, &spk));
        assert!(commitment::verify_commitment(&kp.pk, &sig, &commit));
        // Reconstruction must recover the exact TX_BASE template.
        let (rebuilt, algo, commit2) = reconstruct_tx_base(&txc, 0).unwrap();
        assert_eq!(algo, Algorithm::Falcon512);
        assert_eq!(commit, commit2);
        assert_eq!(rebuilt, base);
    }

    #[test]
    fn carrier_value_deducted_and_restored() {
        let (base, _, _) = base_fixture();
        let (txc, _) =
            build_commit_tx(&base, Algorithm::Dilithium2, &[0xCC; 32], 3, 100_000_000).unwrap();
        assert_eq!(txc.vout.len(), 1 + 1 + 3);
        assert_eq!(txc.vout[0].value_koinu, 200_000_000);
        let (rebuilt, algo, _) = reconstruct_tx_base(&txc, 300_000_000).unwrap();
        assert_eq!(algo, Algorithm::Dilithium2);
        assert_eq!(rebuilt, base);
    }

    #[test]
    fn build_rejects_bad_inputs() {
        let (base, _, _) = base_fixture();
        assert!(build_commit_tx(&base, Algorithm::Ecdsa, &[0; 32], 0, 0).is_err());
        assert!(build_commit_tx(&base, Algorithm::Falcon512, &[0; 32], 6, 100_000_000).is_err()); // 600M > 500M
        let empty = TxTemplate::new(vec![TxIn::unsigned([0; 32], 0)], vec![]);
        assert!(build_commit_tx(&empty, Algorithm::Falcon512, &[0; 32], 0, 0).is_err());
        let _ = SecretBytes::new(vec![]);
    }
}

//! TX_R (reveal tx) construction: spend each TX_C carrier output with the
//! push-only `<TAG8><HDR8><CHUNK0><CHUNK1><CHUNK2><redeem>` scriptSig.
//!
//! Builder inputs: the TX_C outpoints (in part order — any order works since
//! parts carry their index, but in-order keeps txs deterministic), the FULL
//! `pk || sig` bytes, a destination script for the swept carrier value minus
//! fee. Fee floors are enforced by the caller via [`fees`](super::fees) after
//! measuring the built tx; this module only checks `inputs_total >= fee`.

use super::{TxError, TxIn, TxOut, TxTemplate};
use crate::carrier::{build_part_scriptsig, chunk_full, CARRIER_SPK};
use crate::crypto::Algorithm;

/// Build an unsigned TX_R. `carrier_outpoints` are `(prev_txid_serial, vout)`
/// pairs for the TX_C carrier outputs; exactly one per carrier part.
/// `dest_spk` receives `inputs_total - fee_koinu`.
pub fn build_reveal_tx(
    algorithm: Algorithm,
    carrier_outpoints: &[([u8; 32], u32)],
    pk: &[u8],
    sig: &[u8],
    dest_spk: Vec<u8>,
    input_value_each_koinu: i64,
    fee_koinu: i64,
) -> Result<TxTemplate, TxError> {
    if !algorithm.is_pq() {
        return Err(TxError::InvalidInput(
            "reveal tx needs a PQ algorithm".to_string(),
        ));
    }
    if fee_koinu < 0 || input_value_each_koinu < 0 {
        return Err(TxError::InvalidInput(
            "reveal fee/input value is negative".to_string(),
        ));
    }
    let parts = chunk_full(algorithm, pk, sig).map_err(|e| TxError::Malformed(e.to_string()))?;
    if carrier_outpoints.len() != parts.len() {
        return Err(TxError::InvalidInput(format!(
            "carrier outpoints {} != part count {}",
            carrier_outpoints.len(),
            parts.len()
        )));
    }
    let inputs_total = (parts.len() as i64)
        .checked_mul(input_value_each_koinu)
        .ok_or_else(|| TxError::InvalidInput("reveal inputs total overflows".to_string()))?;
    let dest_value =
        inputs_total
            .checked_sub(fee_koinu)
            .ok_or_else(|| TxError::InsufficientFunds {
                inputs: inputs_total,
                needed: fee_koinu,
            })?;
    if dest_value < 0 {
        return Err(TxError::InsufficientFunds {
            inputs: inputs_total,
            needed: fee_koinu,
        });
    }
    let mut vin = Vec::with_capacity(parts.len());
    for (part, (prev, vout)) in parts.iter().zip(carrier_outpoints.iter()) {
        vin.push(TxIn {
            prev_txid: *prev,
            vout: *vout,
            script_sig: build_part_scriptsig(part),
            sequence: 0xffff_ffff,
        });
    }
    // Sanity: every carrier input spends a carrier-spk-shaped output. We only
    // have outpoints here (not the spent spks), so this is documented, not
    // checked — verifiers match TX_R inputs against TX_C carrier outputs.
    let _ = CARRIER_SPK;
    Ok(TxTemplate::new(
        vin,
        vec![TxOut {
            value_koinu: dest_value,
            script_pubkey: dest_spk,
        }],
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::parse_part_scriptsig;

    #[test]
    fn falcon_reveal_single_input_shape() {
        let pk = vec![0x11u8; 897];
        let sig = vec![0x22u8; 655];
        let txr = build_reveal_tx(
            Algorithm::Falcon512,
            &[([0xAA; 32], 2)],
            &pk,
            &sig,
            vec![0x76, 0xa9],
            100_000_000,
            200_000,
        )
        .unwrap();
        assert_eq!(txr.vin.len(), 1);
        assert_eq!(txr.vout[0].value_koinu, 99_800_000);
        let part = parse_part_scriptsig(&txr.vin[0].script_sig).unwrap();
        assert_eq!(
            (part.algorithm, part.index, part.total),
            (Algorithm::Falcon512, 0, 1)
        );
        assert_eq!((part.pk_len, part.full_len), (897, 1552));
    }

    #[test]
    fn dilithium_reveal_three_inputs_and_fee_math() {
        let outpoints = [([0xBBu8; 32], 2), ([0xBBu8; 32], 3), ([0xBBu8; 32], 4)];
        let txr = build_reveal_tx(
            Algorithm::Dilithium2,
            &outpoints,
            &vec![0x11u8; 1312],
            &vec![0x22u8; 2420],
            vec![0x76],
            100_000_000,
            500_000,
        )
        .unwrap();
        assert_eq!(txr.vin.len(), 3);
        assert_eq!(txr.vout[0].value_koinu, 299_500_000);
    }

    #[test]
    fn rejects_wrong_outpoint_count_and_bad_fee() {
        let pk = vec![0x11u8; 897];
        let sig = vec![0x22u8; 655];
        assert!(
            build_reveal_tx(Algorithm::Falcon512, &[], &pk, &sig, vec![], 100_000_000, 0).is_err()
        );
        assert!(
            build_reveal_tx(Algorithm::Ecdsa, &[([0; 32], 0)], &pk, &sig, vec![], 1, 0).is_err()
        );
        // Fee exceeds inputs.
        assert!(build_reveal_tx(
            Algorithm::Falcon512,
            &[([0xAA; 32], 2)],
            &pk,
            &sig,
            vec![],
            100_000,
            200_000
        )
        .is_err());
    }
}

//! Sweep builder (pure): spend a foreign key's whole UTXO set into one output.
//!
//! `sweep_amount = total - fee`, enforced positive with checked arithmetic —
//! there is no change output, so every koinu above the fee lands at the
//! destination. Signing happens in the API layer with the pasted WIF secret.

use super::fees::check_tx_c_fee;
use super::utxo::Utxo;
use super::{TxError, TxIn, TxOut, TxTemplate};

pub struct SweepPlan {
    pub tx: TxTemplate,
    pub total_koinu: i64,
    pub fee_koinu: i64,
    pub sweep_koinu: i64,
}

/// Build the unsigned sweep template. Refuses empty sets, below-floor fees,
/// fees that eat the whole balance, and integer overflow.
pub fn build_sweep_tx(
    utxos: &[Utxo],
    dest_spk: &[u8],
    fee_koinu: i64,
    floor_koinu: i64,
) -> Result<SweepPlan, TxError> {
    if utxos.is_empty() {
        return Err(TxError::InvalidInput(
            "nothing to sweep (no UTXOs)".to_string(),
        ));
    }
    check_tx_c_fee(fee_koinu, floor_koinu)?;
    let mut total: i64 = 0;
    for u in utxos {
        total = total
            .checked_add(u.value_koinu)
            .ok_or_else(|| TxError::InvalidInput("sweep total overflows i64".to_string()))?;
    }
    let sweep_koinu = total
        .checked_sub(fee_koinu)
        .filter(|s| *s > 0)
        .ok_or_else(|| TxError::InsufficientFunds {
            inputs: total,
            needed: fee_koinu.saturating_add(1),
        })?;
    let vin: Vec<TxIn> = utxos
        .iter()
        .map(|u| TxIn::unsigned(u.txid_serial, u.vout))
        .collect();
    let tx = TxTemplate::new(
        vin,
        vec![TxOut {
            value_koinu: sweep_koinu,
            script_pubkey: dest_spk.to_vec(),
        }],
    );
    Ok(SweepPlan {
        tx,
        total_koinu: total,
        fee_koinu,
        sweep_koinu,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::fees::TX_C_MIN_KOINU;

    fn utxo(vout: u32, value: i64) -> Utxo {
        Utxo {
            txid_serial: [0x11; 32],
            vout,
            script_pubkey: vec![0x76, 0xa9],
            value_koinu: value,
        }
    }

    #[test]
    fn sweep_math_single_output_no_change() {
        let plan = build_sweep_tx(
            &[utxo(0, 1_000_000), utxo(1, 500_000)],
            &vec![0xaa; 25],
            100_000,
            TX_C_MIN_KOINU,
        )
        .unwrap();
        assert_eq!(
            (plan.total_koinu, plan.fee_koinu, plan.sweep_koinu),
            (1_500_000, 100_000, 1_400_000)
        );
        assert_eq!(plan.tx.vin.len(), 2);
        assert_eq!(plan.tx.vout.len(), 1);
        assert_eq!(plan.tx.vout[0].value_koinu, 1_400_000);
        assert_eq!(plan.tx.vout[0].script_pubkey, vec![0xaa; 25]);
    }

    #[test]
    fn sweep_refusals() {
        let one = [utxo(0, 200_000)];
        let dest = vec![0xaa; 25];
        assert!(build_sweep_tx(&[], &dest, 100_000, TX_C_MIN_KOINU).is_err());
        assert!(build_sweep_tx(&one, &dest, 99_999, TX_C_MIN_KOINU).is_err());
        // Fee eats everything: nothing left to sweep.
        assert!(build_sweep_tx(&one, &dest, 200_000, TX_C_MIN_KOINU).is_err());
        assert!(build_sweep_tx(&one, &dest, 300_000, TX_C_MIN_KOINU).is_err());
        // i64 overflow fails closed instead of wrapping into a fortune.
        let huge = [utxo(0, i64::MAX), utxo(1, 1)];
        assert!(build_sweep_tx(&huge, &dest, 100_000, TX_C_MIN_KOINU).is_err());
    }
}

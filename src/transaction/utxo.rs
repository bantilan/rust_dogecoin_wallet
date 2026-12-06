//! UTXO model + coin selection (smallest-sufficient greedy).
//!
//! Selection sorts candidates ascending by value and accumulates until the
//! target is covered, which minimizes change and input count for typical
//! wallets. All values are integer koinu.

use super::{serial_to_txid_hex, TxError};

/// Spendable output reference. `txid_serial` is in SERIALIZATION order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Utxo {
    pub txid_serial: [u8; 32],
    pub vout: u32,
    pub script_pubkey: Vec<u8>,
    pub value_koinu: i64,
}

impl Utxo {
    pub fn txid_hex(&self) -> String {
        serial_to_txid_hex(&self.txid_serial)
    }

    pub fn outpoint(&self) -> String {
        format!("{}:{}", self.txid_hex(), self.vout)
    }
}

impl From<&crate::storage::StoredUtxo> for Utxo {
    fn from(s: &crate::storage::StoredUtxo) -> Self {
        // StoredUtxo.txid_hex is display order; convert (invalid hex can only
        // come from a corrupt db, so fall back to zeros rather than panic —
        // callers re-validate before signing).
        let serial = super::txid_hex_to_serial(&s.txid_hex).unwrap_or([0u8; 32]);
        Self {
            txid_serial: serial,
            vout: s.vout,
            script_pubkey: s.spk.clone(),
            value_koinu: s.value_koinu,
        }
    }
}

/// Selection result: the chosen inputs plus the summed value.
#[derive(Debug, Clone)]
pub struct Selection {
    pub inputs: Vec<Utxo>,
    pub total_koinu: i64,
}

impl Selection {
    /// Change owed back to the wallet: `total - spent`. Errors if negative
    /// (caller bug — [`select_utxos`] guarantees coverage).
    pub fn change(&self, spent_koinu: i64) -> Result<i64, TxError> {
        self.total_koinu
            .checked_sub(spent_koinu)
            .filter(|c| *c >= 0)
            .ok_or_else(|| TxError::InsufficientFunds {
                inputs: self.total_koinu,
                needed: spent_koinu,
            })
    }
}

/// Cover `target_koinu` from `candidates`. Errors on empty set, non-positive
/// target, or insufficient total (with both sums for the error message).
pub fn select_utxos(candidates: &[Utxo], target_koinu: i64) -> Result<Selection, TxError> {
    if target_koinu <= 0 {
        return Err(TxError::InvalidInput(format!(
            "selection target must be positive, got {target_koinu}"
        )));
    }
    let mut sorted: Vec<&Utxo> = candidates.iter().filter(|u| u.value_koinu > 0).collect();
    sorted.sort_by_key(|u| u.value_koinu);
    let mut total = 0i64;
    let mut inputs = Vec::new();
    for u in sorted {
        if total >= target_koinu {
            break;
        }
        total = total.saturating_add(u.value_koinu);
        inputs.push(u.clone());
    }
    if total < target_koinu {
        return Err(TxError::InsufficientFunds {
            inputs: total,
            needed: target_koinu,
        });
    }
    Ok(Selection {
        inputs,
        total_koinu: total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utxo(vout: u32, value: i64) -> Utxo {
        Utxo {
            txid_serial: [vout as u8; 32],
            vout,
            script_pubkey: vec![0x76],
            value_koinu: value,
        }
    }

    #[test]
    fn smallest_sufficient_wins() {
        // 100 + 500 + 1000; target 550 -> picks 100+500 (600), not 1000.
        let sel = select_utxos(&[utxo(0, 1000), utxo(1, 100), utxo(2, 500)], 550).unwrap();
        assert_eq!(sel.total_koinu, 600);
        assert_eq!(sel.inputs.len(), 2);
        assert_eq!(sel.change(550).unwrap(), 50);
    }

    #[test]
    fn exact_match_no_change() {
        let sel = select_utxos(&[utxo(0, 300), utxo(1, 300)], 600).unwrap();
        assert_eq!(sel.change(600).unwrap(), 0);
    }

    #[test]
    fn insufficient_and_bad_targets() {
        let err = select_utxos(&[utxo(0, 100)], 200).unwrap_err();
        assert!(matches!(
            err,
            TxError::InsufficientFunds {
                inputs: 100,
                needed: 200
            }
        ));
        assert!(select_utxos(&[], 10).is_err());
        assert!(select_utxos(&[utxo(0, 100)], 0).is_err());
        assert!(select_utxos(&[utxo(0, 100)], -5).is_err());
        // Zero-value utxos are skipped, not selected.
        assert!(select_utxos(&[utxo(0, 0)], 10).is_err());
    }
}

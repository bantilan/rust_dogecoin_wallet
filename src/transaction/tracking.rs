//! Confirmation tracking: pure state machine over stored tx records.
//!
//! A tracked tx moves `Unseen → Mempool(height=None) → Mined(height, 1 conf) →
//! Confirmed(n)` as the chain tip advances. Depth math is `tip - height + 1`
//! (saturating); reorgs that drop the tip below `height` reset to `Mempool`.

use std::collections::HashMap;

/// Confirmation state of one tracked transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxConfirmation {
    /// Never observed on the network.
    Unseen,
    /// Seen unconfirmed (mempool / broadcast accepted).
    Mempool,
    /// Mined: `confirmations >= 1` at `block_height`.
    Mined {
        block_height: u32,
        confirmations: u32,
    },
}

impl TxConfirmation {
    pub fn confirmations(&self) -> u32 {
        match self {
            Self::Unseen | Self::Mempool => 0,
            Self::Mined { confirmations, .. } => *confirmations,
        }
    }

    pub fn block_height(&self) -> Option<u32> {
        match self {
            Self::Mined { block_height, .. } => Some(*block_height),
            _ => None,
        }
    }
}

/// In-memory tracker; persist snapshots via [`crate::storage::Storage`].
#[derive(Debug, Default)]
pub struct ConfirmationTracker {
    states: HashMap<String, TxConfirmation>,
}

impl ConfirmationTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record a broadcast acceptance / mempool sighting.
    pub fn mark_mempool(&mut self, txid_hex: &str) {
        self.states
            .entry(txid_hex.to_string())
            .and_modify(|s| {
                if matches!(s, TxConfirmation::Unseen) {
                    *s = TxConfirmation::Mempool;
                }
            })
            .or_insert(TxConfirmation::Mempool);
    }

    /// Record mining at `block_height` given the current `tip_height`.
    pub fn mark_mined(&mut self, txid_hex: &str, block_height: u32, tip_height: u32) {
        let confs = tip_height.saturating_sub(block_height).saturating_add(1);
        self.states.insert(
            txid_hex.to_string(),
            TxConfirmation::Mined {
                block_height,
                confirmations: confs.max(1),
            },
        );
    }

    /// Advance all mined states to a new tip. A tip below a tx's height
    /// (reorg) demotes it to [`TxConfirmation::Mempool`].
    pub fn advance_tip(&mut self, tip_height: u32) {
        for state in self.states.values_mut() {
            if let TxConfirmation::Mined {
                block_height,
                confirmations,
            } = state
            {
                if tip_height < *block_height {
                    *state = TxConfirmation::Mempool;
                } else {
                    *confirmations = tip_height - *block_height + 1;
                }
            }
        }
    }

    pub fn get(&self, txid_hex: &str) -> TxConfirmation {
        self.states
            .get(txid_hex)
            .cloned()
            .unwrap_or(TxConfirmation::Unseen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_mempool_mined_confirmed() {
        let mut t = ConfirmationTracker::new();
        assert_eq!(t.get("aa"), TxConfirmation::Unseen);
        t.mark_mempool("aa");
        assert_eq!(t.get("aa"), TxConfirmation::Mempool);
        t.mark_mined("aa", 100, 100);
        assert_eq!(
            t.get("aa"),
            TxConfirmation::Mined {
                block_height: 100,
                confirmations: 1
            }
        );
        t.advance_tip(105);
        assert_eq!(t.get("aa").confirmations(), 6);
        // Reorg below the mining height demotes to mempool.
        t.advance_tip(99);
        assert_eq!(t.get("aa"), TxConfirmation::Mempool);
    }
}

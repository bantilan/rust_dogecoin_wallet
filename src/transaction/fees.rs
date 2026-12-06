//! Fee calculation in integer koinu + enforcement of the network floors.
//!
//! Floors (from the pinned libdogecoin research; also validated in
//! [`Config`](crate::config::Config)):
//! - TX_C (commit tx): fee ≥ 100_000 koinu.
//! - TX_R (reveal tx): fee ≥ 100_000 koinu per KB (rounded UP per whole KB).
//! - Each P2SH carrier output: value ≥ 100_000_000 koinu (1 DOGE).
//!
//! Resulting guidance: Falcon reveal ≈ 2M, Dilithium ≈ 10M, Raccoon ≈ 100M koinu.

use super::TxError;

pub const TX_C_MIN_KOINU: i64 = 100_000;
pub const TX_R_PER_KB_KOINU: i64 = 100_000;
pub const CARRIER_OUTPUT_KOINU: i64 = 100_000_000;

/// Whole kilobytes rounding up: 0 bytes → 0 KB, 1..=1000 → 1 KB, …
pub fn kb_ceil(bytes_len: usize) -> u64 {
    bytes_len.div_ceil(1000) as u64
}

/// Required TX_R fee for a reveal of `tx_len_bytes`: `kb_ceil * per_kb`.
pub fn required_tx_r_fee(tx_len_bytes: usize, per_kb_koinu: i64) -> i64 {
    kb_ceil(tx_len_bytes).saturating_mul(per_kb_koinu.max(0) as u64) as i64
}

/// Enforce the TX_C minimum fee floor.
pub fn check_tx_c_fee(paid_koinu: i64, floor_koinu: i64) -> Result<(), TxError> {
    if paid_koinu < floor_koinu {
        return Err(TxError::FeeTooLow {
            what: "TX_C",
            paid: paid_koinu,
            floor: floor_koinu,
        });
    }
    Ok(())
}

/// Enforce the TX_R per-KB fee floor for a reveal of `tx_len_bytes`.
pub fn check_tx_r_fee(
    paid_koinu: i64,
    tx_len_bytes: usize,
    per_kb_koinu: i64,
) -> Result<(), TxError> {
    let floor = required_tx_r_fee(tx_len_bytes, per_kb_koinu);
    if paid_koinu < floor {
        return Err(TxError::FeeTooLow {
            what: "TX_R",
            paid: paid_koinu,
            floor,
        });
    }
    Ok(())
}

/// Enforce the per-carrier-output value floor.
pub fn check_carrier_output(value_koinu: i64, floor_koinu: i64) -> Result<(), TxError> {
    if value_koinu < floor_koinu {
        return Err(TxError::FeeTooLow {
            what: "carrier output",
            paid: value_koinu,
            floor: floor_koinu,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kb_rounding_and_r_fee() {
        assert_eq!(kb_ceil(0), 0);
        assert_eq!(kb_ceil(1), 1);
        assert_eq!(kb_ceil(1000), 1);
        assert_eq!(kb_ceil(1001), 2);
        // Research guidance cross-check: Falcon reveal ~1675B -> 2KB -> 200_000.
        assert_eq!(required_tx_r_fee(1675, TX_R_PER_KB_KOINU), 200_000);
        // Raccoon reveal ~39KB -> ~100M koinu order of magnitude.
        let raccoon = required_tx_r_fee(39_000, TX_R_PER_KB_KOINU);
        assert_eq!(raccoon, 3_900_000);
    }

    #[test]
    fn floors_enforced() {
        assert!(check_tx_c_fee(100_000, TX_C_MIN_KOINU).is_ok());
        assert!(check_tx_c_fee(99_999, TX_C_MIN_KOINU).is_err());
        assert!(check_tx_r_fee(200_000, 1675, TX_R_PER_KB_KOINU).is_ok());
        assert!(check_tx_r_fee(100_000, 1675, TX_R_PER_KB_KOINU).is_err());
        assert!(check_carrier_output(100_000_000, CARRIER_OUTPUT_KOINU).is_ok());
        assert!(check_carrier_output(10_000_000, CARRIER_OUTPUT_KOINU).is_err());
    }
}

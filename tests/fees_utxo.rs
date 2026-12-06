//! Stage 5 integration tests: fee calculation + floors and UTXO selection.
//! All money is integer koinu; floors come from the pinned research.

use rust_dogecoin_wallet::transaction::fees::{
    check_carrier_output, check_tx_c_fee, check_tx_r_fee, kb_ceil, required_tx_r_fee,
    CARRIER_OUTPUT_KOINU, TX_C_MIN_KOINU, TX_R_PER_KB_KOINU,
};
use rust_dogecoin_wallet::transaction::utxo::{select_utxos, Utxo};
use rust_dogecoin_wallet::transaction::TxError;

fn utxo(vout: u32, value: i64) -> Utxo {
    Utxo {
        txid_serial: [vout as u8; 32],
        vout,
        script_pubkey: vec![0x76, 0xa9],
        value_koinu: value,
    }
}

#[test]
fn fee_floor_constants() {
    assert_eq!(TX_C_MIN_KOINU, 100_000);
    assert_eq!(TX_R_PER_KB_KOINU, 100_000);
    assert_eq!(CARRIER_OUTPUT_KOINU, 100_000_000); // 1 DOGE
}

#[test]
fn kb_rounds_up_per_whole_kb() {
    assert_eq!(kb_ceil(0), 0);
    assert_eq!(kb_ceil(1), 1);
    assert_eq!(kb_ceil(999), 1);
    assert_eq!(kb_ceil(1000), 1);
    assert_eq!(kb_ceil(1001), 2);
    assert_eq!(kb_ceil(2000), 2);
    assert_eq!(kb_ceil(39_000), 39);
}

#[test]
fn reveal_fee_guidance_per_algorithm() {
    // Research guidance: Falcon ~1675 B -> 2 KB; Dilithium ~5 KB; Raccoon ~39 KB.
    assert_eq!(required_tx_r_fee(1675, TX_R_PER_KB_KOINU), 200_000);
    assert_eq!(required_tx_r_fee(5_000, TX_R_PER_KB_KOINU), 500_000);
    assert_eq!(required_tx_r_fee(39_000, TX_R_PER_KB_KOINU), 3_900_000);
    // Zero-length reveal needs no fee; negative per-kb clamps to 0.
    assert_eq!(required_tx_r_fee(0, TX_R_PER_KB_KOINU), 0);
    assert_eq!(required_tx_r_fee(1675, -5), 0);
}

#[test]
fn floors_enforced_at_boundaries() {
    assert!(check_tx_c_fee(100_000, TX_C_MIN_KOINU).is_ok());
    assert!(check_tx_c_fee(100_001, TX_C_MIN_KOINU).is_ok());
    let err = check_tx_c_fee(99_999, TX_C_MIN_KOINU).unwrap_err();
    assert!(matches!(
        err,
        TxError::FeeTooLow {
            paid: 99_999,
            floor: 100_000,
            ..
        }
    ));

    assert!(check_tx_r_fee(200_000, 1675, TX_R_PER_KB_KOINU).is_ok());
    assert!(check_tx_r_fee(199_999, 1675, TX_R_PER_KB_KOINU).is_err());
    // Exact-KB boundary: 1000 B needs exactly 1 KB of fee.
    assert!(check_tx_r_fee(100_000, 1000, TX_R_PER_KB_KOINU).is_ok());
    assert!(check_tx_r_fee(99_999, 1000, TX_R_PER_KB_KOINU).is_err());

    assert!(check_carrier_output(100_000_000, CARRIER_OUTPUT_KOINU).is_ok());
    assert!(check_carrier_output(99_999_999, CARRIER_OUTPUT_KOINU).is_err());
    // Raccoon mainnet example used 24 x 0.1 DOGE, below the 1-DOGE floor:
    // the floor correctly rejects that legacy shape.
    assert!(check_carrier_output(10_000_000, CARRIER_OUTPUT_KOINU).is_err());
}

#[test]
fn selection_picks_smallest_sufficient_set() {
    // 100 + 500 + 1000; target 550 -> 100+500 (600), not the 1000 alone.
    let sel = select_utxos(&[utxo(0, 1000), utxo(1, 100), utxo(2, 500)], 550).unwrap();
    assert_eq!(sel.total_koinu, 600);
    assert_eq!(sel.inputs.len(), 2);
    assert_eq!(sel.change(550).unwrap(), 50);
    // Single large UTXO wins when it alone covers tightly.
    let sel = select_utxos(&[utxo(0, 10), utxo(1, 600)], 550).unwrap();
    assert_eq!(sel.total_koinu, 610);
}

#[test]
fn selection_exact_match_has_no_change() {
    let sel = select_utxos(&[utxo(0, 300), utxo(1, 300)], 600).unwrap();
    assert_eq!(sel.change(600).unwrap(), 0);
    // change() above the total is a caller bug and errors.
    assert!(sel.change(601).is_err());
}

#[test]
fn selection_rejects_insufficient_and_bad_targets() {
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
    // Zero/negative-value UTXOs are skipped, never selected.
    assert!(select_utxos(&[utxo(0, 0)], 10).is_err());
    assert!(select_utxos(&[utxo(0, -50), utxo(1, 0)], 10).is_err());
    let sel = select_utxos(&[utxo(0, 0), utxo(1, 700)], 600).unwrap();
    assert_eq!(sel.inputs.len(), 1);
    assert_eq!(sel.inputs[0].value_koinu, 700);
}

#[test]
fn selection_outpoints_are_stable_display_strings() {
    let sel = select_utxos(&[utxo(7, 1_000_000)], 500_000).unwrap();
    let op = sel.inputs[0].outpoint();
    assert!(op.ends_with(":7"));
    assert_eq!(op.len(), 64 + 2);
}

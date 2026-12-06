//! Stage 5 integration tests: legacy tx serialization / parsing and the
//! legacy SIGHASH_ALL (`sighash32`) digest. Pure offline.

use rust_dogecoin_wallet::transaction::sighash::{sighash32, SIGHASH_ALL};
use rust_dogecoin_wallet::transaction::{
    parse_legacy, serial_to_txid_hex, txid_hex_to_serial, TxIn, TxOut, TxTemplate, COIN_KOINU,
};

fn p2pkh_spk(fill: u8) -> Vec<u8> {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend_from_slice(&[fill; 20]);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

fn fixture() -> (TxTemplate, Vec<u8>) {
    let spk = p2pkh_spk(0x11);
    let tx = TxTemplate::new(
        vec![TxIn::unsigned([0xAA; 32], 0), TxIn::unsigned([0xBB; 32], 1)],
        vec![TxOut {
            value_koinu: 50_000_000,
            script_pubkey: spk.clone(),
        }],
    );
    (tx, spk)
}

#[test]
fn koinu_constant_is_one_doge() {
    assert_eq!(COIN_KOINU, 100_000_000);
}

#[test]
fn serialize_parse_roundtrip_preserves_everything() {
    let (tx, _) = fixture();
    let raw = tx.serialize();
    let back = parse_legacy(&raw).unwrap();
    assert_eq!(back, tx);
    assert_eq!(back.txid_hex(), tx.txid_hex());
    assert_eq!(back.txid_hex().len(), 64);
    assert_eq!(back.serialized_len(), raw.len());
    assert_eq!(tx.total_out_koinu(), 50_000_000);
    // Empty vin/vout edge shapes also roundtrip.
    let empty = TxTemplate::new(vec![], vec![]);
    assert_eq!(parse_legacy(&empty.serialize()).unwrap(), empty);
}

#[test]
fn txid_endianness_is_documented_and_stable() {
    // Display txid of the Falcon mainnet TX_C (research vector): conversion
    // must roundtrip, and serial order must be the byte reverse of display.
    let display = "f26940627dad32d5f86c1b17f9be96bf413dbe78b181721b73677d6fe7bd81ed";
    let serial = txid_hex_to_serial(display).unwrap();
    assert_eq!(serial_to_txid_hex(&serial), display);
    let raw: Vec<u8> = hex::decode(display).unwrap();
    assert_eq!(
        serial.as_slice(),
        raw.iter().rev().copied().collect::<Vec<u8>>().as_slice()
    );
    // Two serializations of the same template share a txid; any mutation changes it.
    let (mut tx, _) = fixture();
    let id = tx.txid_hex();
    tx.vout[0].value_koinu += 1;
    assert_ne!(tx.txid_hex(), id);
    // Bad inputs rejected, never panic.
    assert!(txid_hex_to_serial("short").is_err());
    assert!(txid_hex_to_serial(&"zz".repeat(32)).is_err());
    assert!(txid_hex_to_serial("").is_err());
}

#[test]
fn parse_rejects_truncation_trailing_and_absurd() {
    let (tx, _) = fixture();
    let raw = tx.serialize();
    // Every truncation point must fail (not just the last byte).
    for cut in [1usize, 5, 10, 41, raw.len() - 1] {
        assert!(parse_legacy(&raw[..cut]).is_err(), "cut at {cut} parsed?!");
    }
    let mut trailing = raw.clone();
    trailing.push(0x00);
    assert!(parse_legacy(&trailing).is_err());
    assert!(parse_legacy(b"").is_err());
    // Absurd vin count (compact-size 255 => u64::MAX).
    let mut absurd = vec![0x01, 0x00, 0x00, 0x00, 0xff];
    absurd.extend_from_slice(&u64::MAX.to_le_bytes());
    assert!(parse_legacy(&absurd).is_err());
    // Absurd script length.
    let mut evil = vec![0x01, 0x00, 0x00, 0x00, 0x01];
    evil.extend_from_slice(&[0u8; 32]);
    evil.extend_from_slice(&0u32.to_le_bytes());
    evil.push(0xfe);
    evil.extend_from_slice(&2_000_000u32.to_le_bytes());
    assert!(parse_legacy(&evil).is_err());
}

#[test]
fn sighash_golden_vectors_regression() {
    // Goldens cross-checked with an independent Python legacy-SIGHASH_ALL
    // implementation (Stage 3); pins exact bytes so drift fails loudly.
    let (tx, spk) = fixture();
    assert_eq!(
        hex::encode(sighash32(&tx, 0, &spk, SIGHASH_ALL).unwrap()),
        "cec3f527fba594c5da656f6e9f9f31bcaac295fb3a46888c513e2e10f3d69f20"
    );
    assert_eq!(
        hex::encode(sighash32(&tx, 1, &spk, SIGHASH_ALL).unwrap()),
        "a97899ea7ab2023d23a3306c0e4a2c41629cf04b78fd418f85acadd559277804"
    );
}

#[test]
fn sighash_binds_to_index_script_outputs_and_clears_scriptsigs() {
    let (tx, spk) = fixture();
    let base = sighash32(&tx, 0, &spk, SIGHASH_ALL).unwrap();
    assert_ne!(base, sighash32(&tx, 1, &spk, SIGHASH_ALL).unwrap());
    let mut other = spk.clone();
    other[3] ^= 0x01;
    assert_ne!(base, sighash32(&tx, 0, &other, SIGHASH_ALL).unwrap());
    let mut tx2 = tx.clone();
    tx2.vout[0].value_koinu += 1;
    assert_ne!(base, sighash32(&tx2, 0, &spk, SIGHASH_ALL).unwrap());
    // Pre-existing scriptSigs are cleared before hashing.
    let mut tx3 = tx.clone();
    tx3.vin[0].script_sig = vec![0xde, 0xad, 0xbe, 0xef];
    tx3.vin[1].script_sig = vec![0x01];
    assert_eq!(base, sighash32(&tx3, 0, &spk, SIGHASH_ALL).unwrap());
    // Determinism.
    assert_eq!(base, sighash32(&tx, 0, &spk, SIGHASH_ALL).unwrap());
}

#[test]
fn sighash_rejects_bad_index_and_hash_type() {
    let (tx, spk) = fixture();
    assert!(sighash32(&tx, 2, &spk, SIGHASH_ALL).is_err());
    assert!(sighash32(&tx, 99, &spk, SIGHASH_ALL).is_err());
    assert!(sighash32(&tx, 0, &spk, 0).is_err());
    assert!(sighash32(&tx, 0, &spk, 2).is_err()); // SIGHASH_NONE unsupported
    assert!(sighash32(&tx, 0, &spk, 3).is_err());
    let empty = TxTemplate::new(vec![], vec![]);
    assert!(sighash32(&empty, 0, &spk, SIGHASH_ALL).is_err());
}

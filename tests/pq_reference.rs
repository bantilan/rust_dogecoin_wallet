//! Offline compatibility proof against the Dogechain-verified reference pair
//! (libdogecoin_pqc_v1 / Falcon-512) plus the wallet's own incomplete pair.
//!
//! Fixtures (public on-chain data, pinned by txid):
//! - `ref_txc.hex` 8f8e…41b4 (453 B, block 6488607) + `ref_txr.hex` 1b54…66fe
//!   (1673 B, same block): Dogechain `verified`, sighash
//!   b394b655…c54ba, commitment cbc2aa28…60e0e, pk 897 / sig 655.
//! - `mine_txc.hex` 0c73…c6c (305 B, block 6486702) + `mine_txr.hex` 4e1d…b42a
//!   (1676 B, built by this wallet, never broadcast): Dogechain
//!   `commitment_only`, commitment c5042f6c…4f9592.
//!
//! STRICTLY OFFLINE: parse + hash + PQ-verify only. Nothing broadcasts.

use rust_dogecoin_wallet::carrier::{parse_part_scriptsig, reassemble, CARRIER_SPK};
use rust_dogecoin_wallet::crypto::commitment::{parse_opreturn, verify_commitment};
use rust_dogecoin_wallet::crypto::Algorithm;
use rust_dogecoin_wallet::transaction::commit::reconstruct_tx_base;
use rust_dogecoin_wallet::transaction::sighash::{sighash32, SIGHASH_ALL};
use rust_dogecoin_wallet::transaction::{parse_legacy, serial_to_txid_hex};
use rust_dogecoin_wallet::verification::{verify_full_reveal, VerificationStatus};
use rust_dogecoin_wallet::wallet::{decode_address, p2pkh_script};

fn load(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let hex_str =
        std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing fixture {path}"));
    hex::decode(hex_str.trim()).expect("fixture is hex")
}

/// P2PKH scriptPubKey for a base58 address on the given prefix.
fn spk_of(addr: &str, prefix: u8) -> Vec<u8> {
    let (version, hash) = decode_address(addr).expect("fixture address decodes");
    assert_eq!(version, prefix, "fixture address network");
    p2pkh_script(&hash)
}

#[test]
fn reference_pair_matches_upstream_wire_shape() {
    let txc = parse_legacy(&load("ref_txc.hex")).unwrap();
    let txr = parse_legacy(&load("ref_txr.hex")).unwrap();
    assert_eq!(
        txc.txid_hex(),
        "8f8e1b1bf10926dc2f073922c45fc9b34777b2c98bfdce6b20c4e06881e941b4"
    );
    assert_eq!(
        txr.txid_hex(),
        "1b5411e82b7c985aee61f58b14d26c63f99e33fe5f28298e48d482b1cd6b66fe"
    );
    // Header fields.
    assert_eq!((txc.version, txc.locktime), (1, 0));
    assert_eq!((txr.version, txr.locktime), (1, 0));
    assert!(txc.vin.iter().all(|i| i.sequence == 0xffff_ffff));
    assert!(txr.vin.iter().all(|i| i.sequence == 0xffff_ffff));
    // TX_C: [change, payment, OP_RETURN, carrier].
    assert_eq!(txc.vout.len(), 4);
    assert_eq!(txc.vout[0].value_koinu, 9_304_550_272);
    assert_eq!(txc.vout[1].value_koinu, 20_000_000);
    assert_eq!(txc.vout[2].value_koinu, 0);
    assert_eq!(txc.vout[3].value_koinu, 100_000_000);
    assert_eq!(txc.vout[3].script_pubkey, CARRIER_SPK.to_vec());
    let (algo, commit) = parse_opreturn(&txc.vout[2].script_pubkey).unwrap();
    assert_eq!(algo, Algorithm::Falcon512);
    assert_eq!(
        hex::encode(commit),
        "cbc2aa285da340af98e55664786cbc9805fec091844009bf4a27aec402460e0e"
    );
    // TX_C fee: inputs 94.26550272 - outputs 94.24550272 = 0.02 DOGE.
    assert_eq!(txc.total_out_koinu(), 9_424_550_272);
    // TX_R: one carrier input -> P2PKH sweep; fee 0.02 DOGE.
    assert_eq!(txr.vin.len(), 1);
    assert_eq!(serial_to_txid_hex(&txr.vin[0].prev_txid), txc.txid_hex());
    assert_eq!(txr.vin[0].vout, 3);
    assert_eq!(txr.vout.len(), 1);
    assert_eq!(txr.vout[0].value_koinu, 98_000_000);
    assert_eq!(txr.serialized_len(), 1673);
    // Carrier scriptSig: TAG8 + HDR8 + 3 chunks + redeem; PUSHDATA2 for 520 B.
    let part = parse_part_scriptsig(&txr.vin[0].script_sig).unwrap();
    assert_eq!(
        (part.algorithm, part.index, part.total),
        (Algorithm::Falcon512, 0, 1)
    );
    assert_eq!((part.pk_len, part.full_len), (897, 1552));
    assert_eq!(txr.vin[0].script_sig.len(), 1586);
    let (pk, sig) = reassemble(std::slice::from_ref(&part)).unwrap();
    assert_eq!((pk.len(), sig.len()), (897, 655));
    assert!(verify_commitment(&pk, &sig, &commit));
}

#[test]
fn reference_pair_fully_verifies_with_dogechain_sighash() {
    let txc = parse_legacy(&load("ref_txc.hex")).unwrap();
    let txr = parse_legacy(&load("ref_txr.hex")).unwrap();
    // Input-0 owner from the Dogechain input list (mainnet P2PKH prefix 0x1e).
    let spk0 = spk_of("DGbXomcwpvxAcTgssuUBAVesr8qHfarMib", 0x1e);
    // The on-chain ECDSA signature must validate against that script.
    assert!(rust_dogecoin_wallet::transaction::sign::verify_p2pkh_input(
        &txc, 0, &spk0
    ));
    // TX_BASE sighash must equal Dogechain's independently published digest.
    let (base, _, _) = reconstruct_tx_base(&txc, 100_000_000).unwrap();
    let sighash = sighash32(&base, 0, &spk0, SIGHASH_ALL).unwrap();
    assert_eq!(
        hex::encode(sighash),
        "b394b655c6a7d220be614d333c1e3664363c637c010d2024ed03e8266c9c54ba"
    );
    let report = verify_full_reveal(&txc, &txr, Algorithm::Falcon512, &spk0, 100_000_000);
    assert_eq!(
        report.status,
        VerificationStatus::FullyVerified,
        "{}",
        report.detail
    );
    assert_eq!(report.pk_len, Some(897));
    assert_eq!(report.sig_len, Some(655));
}

#[test]
fn own_pair_is_well_formed_and_locally_verifiable() {
    let txc = parse_legacy(&load("mine_txc.hex")).unwrap();
    let txr = parse_legacy(&load("mine_txr.hex")).unwrap();
    assert_eq!(
        txc.txid_hex(),
        "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c"
    );
    assert_eq!(
        txr.txid_hex(),
        "4e1d8ae42eb48ad41ef482e8ac3bbc509389cbc93c1d9ad3c3150bf1be02b42a"
    );
    assert_eq!((txc.version, txc.locktime), (1, 0));
    assert_eq!((txr.version, txr.locktime), (1, 0));
    // Same shape as the reference: OP_RETURN at vout 2, carrier at vout 3.
    assert_eq!(txc.vout.len(), 4);
    assert_eq!(txc.vout[2].value_koinu, 0);
    assert_eq!(txc.vout[3].script_pubkey, CARRIER_SPK.to_vec());
    let (algo, commit) = parse_opreturn(&txc.vout[2].script_pubkey).unwrap();
    assert_eq!(algo, Algorithm::Falcon512);
    assert_eq!(
        hex::encode(commit),
        "c5042f6c9b124e019e893c1031a7e07868ca370c455451f1c3620e7a9a4f9592"
    );
    // TX_C fee 300_000 koinu (>= 100_000 floor); TX_R fee 200_000 (2 KB).
    assert_eq!(txc.total_out_koinu(), 1_252_588_000);
    assert_eq!(txr.vout[0].value_koinu, 99_800_000);
    assert_eq!(txr.serialized_len(), 1676);
    // Carrier linkage + variable-length Falcon payload (sig 658, still 1 part).
    assert_eq!(serial_to_txid_hex(&txr.vin[0].prev_txid), txc.txid_hex());
    assert_eq!(txr.vin[0].vout, 3);
    let part = parse_part_scriptsig(&txr.vin[0].script_sig).unwrap();
    assert_eq!(
        (part.algorithm, part.index, part.total),
        (Algorithm::Falcon512, 0, 1)
    );
    assert_eq!((part.pk_len, part.full_len), (897, 1555));
    let (pk, sig) = reassemble(std::slice::from_ref(&part)).unwrap();
    assert_eq!((pk.len(), sig.len()), (897, 658));
    assert!(verify_commitment(&pk, &sig, &commit));
    // Full PQ verification over the rebuilt TX_BASE (input-0 owner DDAJ…).
    let spk0 = spk_of("DDAJKTvctFAoZBMQxXuftoUyog8Fn2DX1W", 0x1e);
    assert!(rust_dogecoin_wallet::transaction::sign::verify_p2pkh_input(
        &txc, 0, &spk0
    ));
    let report = verify_full_reveal(&txc, &txr, Algorithm::Falcon512, &spk0, 100_000_000);
    assert_eq!(
        report.status,
        VerificationStatus::FullyVerified,
        "{}",
        report.detail
    );
}

#[test]
fn reference_verification_rejects_wrong_spk_and_tampered_reveal() {
    let txc = parse_legacy(&load("ref_txc.hex")).unwrap();
    let txr = parse_legacy(&load("ref_txr.hex")).unwrap();
    let good_spk = spk_of("DGbXomcwpvxAcTgssuUBAVesr8qHfarMib", 0x1e);
    // Wrong input-0 script -> sighash binds to a different script -> invalid.
    let mut bad_spk = good_spk.clone();
    bad_spk[5] ^= 0x01;
    let report = verify_full_reveal(&txc, &txr, Algorithm::Falcon512, &bad_spk, 100_000_000);
    assert_eq!(report.status, VerificationStatus::Failed);
    // Tampered chunk -> recommit mismatch, never green.
    let mut evil = txr.clone();
    let last = evil.vin[0].script_sig.len() - 1;
    evil.vin[0].script_sig[last - 7] ^= 0x01;
    let report = verify_full_reveal(&txc, &evil, Algorithm::Falcon512, &good_spk, 100_000_000);
    assert!(!report.status.is_success());
    // Wrong carrier total -> TX_BASE rebuild differs -> sighash differs.
    let report = verify_full_reveal(&txc, &txr, Algorithm::Falcon512, &good_spk, 200_000_000);
    assert_eq!(report.status, VerificationStatus::Failed);
    let _ = last;
}

//! Stage 5 regression tests: known mainnet PQ vectors from the pinned
//! research (prior result 1). These pin the exact on-chain commitment bytes
//! so any drift in tags, hashes, or constants fails loudly.
//!
//! STRICTLY OFFLINE: parsing + hashing only. Nothing here broadcasts, and
//! nothing here needs a node.

use rust_dogecoin_wallet::carrier::{
    build_hdr8, chunk_full, expected_parts, CARRIER_SPK, REDEEM_SCRIPT,
};
use rust_dogecoin_wallet::crypto::commitment::{
    build_opreturn, parse_opreturn, OPRETURN_SCRIPT_LEN,
};
use rust_dogecoin_wallet::crypto::Algorithm;
use rust_dogecoin_wallet::transaction::{serial_to_txid_hex, txid_hex_to_serial};
use rust_dogecoin_wallet::wallet::{hash160, p2sh_script};

/// One published PQ demonstration, per the pinned research.
struct MainnetVector {
    algorithm: Algorithm,
    /// TX_C display txid + block height.
    txc_txid: &'static str,
    txc_height: u32,
    /// TX_R display txid.
    txr_txid: &'static str,
    /// Canonical OP_RETURN script hex (vout1 of TX_C).
    opreturn_hex: &'static str,
    /// Commitment hex (last 32 bytes of the OP_RETURN).
    commit_hex: &'static str,
    /// Published pk / sig lengths from the TX_R analysis.
    pk_len: usize,
    sig_len: usize,
    /// Published sighash32 digest (binds to the on-chain TX_BASE bytes).
    sighash_hex: &'static str,
}

const VECTORS: [MainnetVector; 3] = [
    MainnetVector {
        algorithm: Algorithm::Falcon512,
        txc_txid: "f26940627dad32d5f86c1b17f9be96bf413dbe78b181721b73677d6fe7bd81ed",
        txc_height: 6173895,
        txr_txid: "a65bbc366c3c670a8b5c57a205db818365e8b9cb955683eec2f171f6d4c52ff5",
        opreturn_hex:
            "6a24464c4331e780b663d19966bc8f4ca355fb61bdf7d6b66885e8a75a212bd368a6fb0dcac2",
        commit_hex: "e780b663d19966bc8f4ca355fb61bdf7d6b66885e8a75a212bd368a6fb0dcac2",
        pk_len: 897,
        sig_len: 655,
        sighash_hex: "b13fc8828d8855d6c7870a68d98611d73ba93846a188bf6a764c5cbbf5673c32",
    },
    MainnetVector {
        algorithm: Algorithm::Dilithium2,
        txc_txid: "822044a82f070da8d9d4a7c6e6e26359b50300b5ee1020c10fe0c76a11b7c933",
        txc_height: 6173897,
        txr_txid: "7e36376ad9124a89788557f556b4138e2a0ad110158e0284461a345e83ad5eaa",
        opreturn_hex:
            "6a2444494c32f8dda582556e73e4abd62f6f69354faebed920100bec13944516ffea226c99ca",
        commit_hex: "f8dda582556e73e4abd62f6f69354faebed920100bec13944516ffea226c99ca",
        pk_len: 1312,
        sig_len: 2420,
        sighash_hex: "247b35092bd91541a6dee7b7b7ea89ab4ec153eaca26a2624ab411f01b42e99a",
    },
    MainnetVector {
        algorithm: Algorithm::RaccoonG44,
        txc_txid: "094520f6282ba31ef4bfca7da3879dd1c8c08e77091e51b7340231415d3aadcc",
        txc_height: 6201551,
        txr_txid: "c7f00cd24b1049948ec94e96d999fb6cf995519abb2a66eebe7e8933dd092b8b",
        opreturn_hex:
            "6a2452434734ac10a26b7685b020b2dd1f1e4654ab4d8f055bc354ee147bca12dfe44186d084",
        commit_hex: "ac10a26b7685b020b2dd1f1e4654ab4d8f055bc354ee147bca12dfe44186d084",
        pk_len: 16144,
        sig_len: 20768,
        sighash_hex: "dcd0bb61c52a78c124c2222d9a67f2d71d2b5e8d19a9725b53419f7c0df26424",
    },
];

#[test]
fn mainnet_opreturn_vectors_parse_and_rebuild() {
    for v in &VECTORS {
        let script = hex::decode(v.opreturn_hex).unwrap();
        assert_eq!(script.len(), OPRETURN_SCRIPT_LEN, "{}", v.txc_txid);
        let (algo, commit) = parse_opreturn(&script).unwrap();
        assert_eq!(algo, v.algorithm);
        assert_eq!(hex::encode(commit), v.commit_hex);
        assert_eq!(
            build_opreturn(algo, &commit).unwrap().as_slice(),
            script.as_slice(),
            "byte-exact rebuild failed for {}",
            v.txc_txid
        );
    }
}

#[test]
fn mainnet_txids_are_well_formed_display_txids() {
    for v in &VECTORS {
        for txid in [v.txc_txid, v.txr_txid] {
            assert_eq!(txid.len(), 64, "{txid}");
            let serial = txid_hex_to_serial(txid).unwrap();
            assert_eq!(serial_to_txid_hex(&serial), txid);
        }
        // Documented sighash digests are 32 bytes and distinct per vector.
        assert_eq!(v.sighash_hex.len(), 64);
        hex::decode(v.sighash_hex).unwrap();
    }
    assert_ne!(VECTORS[0].sighash_hex, VECTORS[1].sighash_hex);
    assert_ne!(VECTORS[1].sighash_hex, VECTORS[2].sighash_hex);
    // Heights pin the vectors to the documented blocks.
    assert_eq!(
        [
            VECTORS[0].txc_height,
            VECTORS[1].txc_height,
            VECTORS[2].txc_height
        ],
        [6173895, 6173897, 6201551]
    );
}

#[test]
fn mainnet_carrier_constants_hold_for_all_vectors() {
    // Shared redeem + spk across all three algorithms (incl. the Raccoon
    // vector's published spk a9149b40…0e87).
    assert_eq!(hex::encode(REDEEM_SCRIPT), "757575757551");
    assert_eq!(
        hex::encode(CARRIER_SPK),
        "a9149b402803555511d15d81207d3e2cb3e6bc365e0e87"
    );
    assert_eq!(p2sh_script(&hash160(&REDEEM_SCRIPT)), CARRIER_SPK.to_vec());
    for v in &VECTORS {
        // Published pk/sig lengths imply the published part counts.
        let want_parts = v.algorithm.part_total().unwrap();
        assert_eq!(expected_parts(v.pk_len + v.sig_len), want_parts);
        // A FULL of exactly the published size chunks into exactly that
        // many parts with consistent HDR8 headers.
        let parts = chunk_full(
            v.algorithm,
            &vec![0xAAu8; v.pk_len],
            &vec![0xBBu8; v.sig_len],
        )
        .unwrap();
        assert_eq!(parts.len() as u8, want_parts);
        for (i, p) in parts.iter().enumerate() {
            let hdr = build_hdr8(p);
            assert_eq!((hdr[1], hdr[2]), (i as u8, want_parts));
            assert_eq!(u16::from_be_bytes([hdr[4], hdr[5]]) as usize, v.pk_len);
        }
    }
    assert_eq!(
        [
            VECTORS[0].algorithm.part_total().unwrap(),
            VECTORS[1].algorithm.part_total().unwrap(),
            VECTORS[2].algorithm.part_total().unwrap()
        ],
        [1, 3, 24]
    );
}

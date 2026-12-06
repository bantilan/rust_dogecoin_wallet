//! Stage 5 integration tests: carrier create / reconstruct, including max
//! sizes and malformed / missing data. Pure offline codec tests.
//!
//! Reference constants (pinned libdogecoin research): redeem `757575757551`,
//! carrier spk `a9149b402803555511d15d81207d3e2cb3e6bc365e0e87`, scriptSig
//! `<TAG8><HDR8><CHUNK0><CHUNK1><CHUNK2><redeem>`, HDR8
//! `[ver=01, idx, total, 00, pk_len BE u16, full_len BE u16]`, ≤520 B chunks.

use rust_dogecoin_wallet::carrier::{
    build_hdr8, build_part_scriptsig, chunk_full, expected_parts, parse_part_scriptsig, reassemble,
    CarrierError, CarrierPart, CARRIER_SPK, CHUNKS_PER_PART, CHUNK_MAX, PART_CAPACITY,
    REDEEM_SCRIPT,
};
use rust_dogecoin_wallet::crypto::Algorithm;
use rust_dogecoin_wallet::transaction::sign::push_data;
use rust_dogecoin_wallet::wallet::{hash160, p2sh_script};

fn patterned(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ seed).collect()
}

fn roundtrip(algo: Algorithm, pk_len: usize, sig_len: usize, want_parts: usize) {
    let pk = patterned(pk_len, 0x11);
    let sig = patterned(sig_len, 0x77);
    let parts = chunk_full(algo, &pk, &sig).unwrap();
    assert_eq!(parts.len(), want_parts, "part count for {algo}");
    assert_eq!(parts.len(), expected_parts(pk_len + sig_len) as usize);
    let mut parsed = Vec::new();
    for p in &parts {
        let script = build_part_scriptsig(p);
        let q = parse_part_scriptsig(&script).unwrap();
        assert_eq!(&q, p);
        parsed.push(q);
    }
    parsed.reverse(); // reassembly must be order-independent
    let (pk2, sig2) = reassemble(&parsed).unwrap();
    assert_eq!(pk2, pk);
    assert_eq!(sig2, sig);
}

#[test]
fn carrier_constants_match_published_libdogecoin_bytes() {
    assert_eq!(hex::encode(REDEEM_SCRIPT), "757575757551");
    assert_eq!(
        hex::encode(CARRIER_SPK),
        "a9149b402803555511d15d81207d3e2cb3e6bc365e0e87"
    );
    // The spk really is OP_HASH160(hash160(redeem))OP_EQUAL.
    let h = hash160(&REDEEM_SCRIPT);
    assert_eq!(hex::encode(h), "9b402803555511d15d81207d3e2cb3e6bc365e0e");
    assert_eq!(p2sh_script(&h), CARRIER_SPK.to_vec());
    assert_eq!(CHUNK_MAX, 520);
    assert_eq!(CHUNKS_PER_PART, 3);
    assert_eq!(PART_CAPACITY, 1560);
}

#[test]
fn real_size_part_counts() {
    // Falcon mainnet TX_R a65bbc…: pk 897 + sig 655 -> 1 part.
    assert_eq!(expected_parts(897 + 655), 1);
    // Dilithium: 1312 + 2420 = 3732 -> 3 parts.
    assert_eq!(expected_parts(1312 + 2420), 3);
    // Raccoon: 16144 + 20768 = 36912 -> 24 parts.
    assert_eq!(expected_parts(16144 + 20768), 24);
    // Boundaries: exact part fill vs one byte over.
    assert_eq!(expected_parts(1560), 1);
    assert_eq!(expected_parts(1561), 2);
    assert_eq!(expected_parts(0), 1);
}

#[test]
fn chunk_parse_reassemble_real_sizes() {
    roundtrip(Algorithm::Falcon512, 897, 655, 1);
    roundtrip(Algorithm::Dilithium2, 1312, 2420, 3);
    roundtrip(Algorithm::RaccoonG44, 16144, 20768, 24);
}

#[test]
fn max_size_signatures_still_chunk_and_verify() {
    // Max-length Falcon sig (752 B): 897+752=1649 spills to 2 parts. The
    // codec is dynamic, so this still roundtrips (documented in MODES.md).
    assert_eq!(expected_parts(897 + 752), 2);
    roundtrip(Algorithm::Falcon512, 897, 752, 2);
    // Fixed-size schemes at their exact maxima.
    roundtrip(Algorithm::Dilithium2, 1312, 2420, 3);
    roundtrip(Algorithm::RaccoonG44, 16144, 20768, 24);
    // HDR8 u16 ceiling: FULL > 65535 bytes is rejected, not truncated.
    let pk = vec![0u8; 16144];
    let too_big = vec![0u8; 65536 - 16144];
    assert!(chunk_full(Algorithm::RaccoonG44, &pk, &too_big).is_err());
    // pk_len > u16::MAX is rejected too.
    assert!(chunk_full(Algorithm::RaccoonG44, &vec![0u8; 65536], &[]).is_err());
    // ECDSA has no carrier encoding.
    assert!(chunk_full(Algorithm::Ecdsa, &[1u8; 33], &[2u8; 64]).is_err());
}

#[test]
fn hdr8_and_tag8_byte_layout() {
    let pk = patterned(1312, 1);
    let sig = patterned(2420, 2);
    let parts = chunk_full(Algorithm::Dilithium2, &pk, &sig).unwrap();
    assert_eq!(parts.len(), 3);
    for (i, p) in parts.iter().enumerate() {
        let hdr = build_hdr8(p);
        assert_eq!(hdr[0], 0x01, "version byte");
        assert_eq!(hdr[1], i as u8, "part index");
        assert_eq!(hdr[2], 3, "part total");
        assert_eq!(hdr[3], 0x00, "reserved byte");
        assert_eq!(u16::from_be_bytes([hdr[4], hdr[5]]) as usize, 1312);
        assert_eq!(u16::from_be_bytes([hdr[6], hdr[7]]) as usize, 3732);
        let script = build_part_scriptsig(p);
        // First push is the 8-byte TAG8 with its push opcode.
        assert_eq!(script[0], 8);
        assert_eq!(&script[1..9], b"DIL2FULL");
    }
    let tag8 = |a: Algorithm| a.carrier_tag8().unwrap();
    assert_eq!(tag8(Algorithm::Falcon512), b"FLC1FULL");
    assert_eq!(tag8(Algorithm::Dilithium2), b"DIL2FULL");
    assert_eq!(tag8(Algorithm::RaccoonG44), b"RCG4FULL");
    assert_eq!(Algorithm::Ecdsa.carrier_tag8(), None);
}

#[test]
fn reassemble_rejects_missing_duplicate_mixed() {
    let parts = chunk_full(Algorithm::Dilithium2, &vec![1u8; 1312], &vec![2u8; 2420]).unwrap();
    assert_eq!(parts.len(), 3);
    // Missing part.
    assert!(reassemble(&parts[..2]).is_err());
    assert!(reassemble(&parts[1..]).is_err());
    assert!(reassemble(&[]).is_err());
    // Duplicate index.
    let dup = vec![parts[0].clone(), parts[0].clone(), parts[2].clone()];
    assert!(reassemble(&[
        dup[0].clone(),
        dup[1].clone(),
        parts[1].clone(),
        dup[2].clone()
    ])
    .is_err());
    // Mixed algorithms.
    let falcon = chunk_full(Algorithm::Falcon512, &vec![3u8; 897], &vec![4u8; 655]).unwrap();
    let mut mixed = parts.clone();
    mixed[2] = falcon[0].clone();
    assert!(reassemble(&mixed).is_err());
    // Mixed totals / lengths.
    let mut bad_total = parts.clone();
    bad_total[1].total = 4;
    assert!(reassemble(&bad_total).is_err());
    // Index >= total.
    let mut bad_idx = parts.clone();
    bad_idx[0].index = 3;
    assert!(reassemble(&bad_idx).is_err());
    // Truncated part data (fewer bytes than full_len claims).
    let mut short = parts.clone();
    short[2].chunks = [vec![], vec![], vec![]];
    assert!(reassemble(&short).is_err());
    // pk_len beyond full_len.
    let mut bad_pk = parts.clone();
    for p in &mut bad_pk {
        p.pk_len = 9999;
    }
    assert!(reassemble(&bad_pk).is_err());
}

fn scriptsig_from_pushes(pushes: &[&[u8]]) -> Vec<u8> {
    let mut s = Vec::new();
    for p in pushes {
        push_data(&mut s, p);
    }
    s
}

#[test]
fn parse_rejects_malformed_scriptsigs() {
    // Empty / non-push-only / wrong push count.
    assert!(parse_part_scriptsig(&[]).is_err());
    assert!(parse_part_scriptsig(&[0x51]).is_err()); // bare OP_1
    assert!(parse_part_scriptsig(&[0x76, 0xa9]).is_err()); // opcodes, not pushes
    let good = chunk_full(Algorithm::Falcon512, &vec![1u8; 897], &vec![2u8; 655]).unwrap();
    let hdr = build_hdr8(&good[0]);
    // 5 pushes instead of 6.
    let s = scriptsig_from_pushes(&[b"FLC1FULL", &hdr, &[], &[], &REDEEM_SCRIPT]);
    assert!(parse_part_scriptsig(&s).is_err());
    // 7 pushes instead of 6.
    let s = scriptsig_from_pushes(&[b"FLC1FULL", &hdr, &[], &[], &[], &REDEEM_SCRIPT, &[]]);
    assert!(parse_part_scriptsig(&s).is_err());
    // Unknown TAG8 (sole disambiguator, incl. the ZK tag ZKP1FULL).
    for tag in [&b"ZZZZZZZZ"[..], &b"ZKP1FULL"[..], &b"short"[..], &[][..]] {
        let s = scriptsig_from_pushes(&[tag, &hdr, &[], &[], &[], &REDEEM_SCRIPT]);
        assert!(
            matches!(parse_part_scriptsig(&s), Err(CarrierError::UnknownTag(_))),
            "tag {tag:?}"
        );
    }
    // Bad HDR8: wrong length, version, reserved byte.
    let s = scriptsig_from_pushes(&[b"FLC1FULL", &[1u8; 7], &[], &[], &[], &REDEEM_SCRIPT]);
    assert!(parse_part_scriptsig(&s).is_err());
    let mut bad_ver = hdr;
    bad_ver[0] = 0x02;
    let s = scriptsig_from_pushes(&[b"FLC1FULL", &bad_ver, &[], &[], &[], &REDEEM_SCRIPT]);
    assert!(parse_part_scriptsig(&s).is_err());
    let mut bad_rsv = hdr;
    bad_rsv[3] = 0x01;
    let s = scriptsig_from_pushes(&[b"FLC1FULL", &bad_rsv, &[], &[], &[], &REDEEM_SCRIPT]);
    assert!(parse_part_scriptsig(&s).is_err());
    // Oversize chunk (>520 B).
    let big = vec![0u8; 521];
    let s = scriptsig_from_pushes(&[b"FLC1FULL", &hdr, &big, &[], &[], &REDEEM_SCRIPT]);
    assert!(parse_part_scriptsig(&s).is_err());
    // Wrong redeem script.
    let s = scriptsig_from_pushes(&[b"FLC1FULL", &hdr, &[], &[], &[], &[0x51u8; 6]]);
    assert!(parse_part_scriptsig(&s).is_err());
    // 520-byte chunks are the legal max and parse fine.
    let edge = vec![0xCCu8; 520];
    let edge_part = CarrierPart {
        algorithm: Algorithm::Falcon512,
        index: 0,
        total: 1,
        pk_len: 897,
        full_len: 1552,
        chunks: [edge, vec![], vec![]],
    };
    let script = build_part_scriptsig(&edge_part);
    assert_eq!(parse_part_scriptsig(&script).unwrap(), edge_part);
}

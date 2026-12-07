//! P2SH carrier chunking + reveal scriptSig codec (TX_C ↔ TX_R).
//!
//! Constants from the pinned libdogecoin research (`pqc_carrier.c`, `such`):
//! - redeem script: `OP_DROP × 5, OP_TRUE` = `757575757551` (6 bytes).
//! - carrier P2SH scriptPubKey: `a9149b402803555511d15d81207d3e2cb3e6bc365e0e87`
//!   (23 bytes; `= OP_HASH160 <hash160(redeem)> OP_EQUAL`).
//! - TX_R input scriptSig (push-only):
//!   `<TAG8><HDR8><CHUNK0><CHUNK1><CHUNK2><redeem>`.
//! - TAG8: `FLC1FULL` / `DIL2FULL` / `RCG4FULL` — the sole disambiguator.
//! - HDR8: `[ver=0x01, part_idx, part_total, 0x00, pk_len BE u16, full_len BE u16]`.
//! - `FULL = pk || sig` is split into parts of ≤1560 bytes (3 × 520B chunks);
//!   short chunks are still pushed, empty ones as `OP_0`.
//!
//! Part counts for real sizes: Falcon 897+~655 → 1, Dilithium 1312+2420 → 3,
//! Raccoon 16144+20768 → 24. (A max-length 752B Falcon sig would spill to 2
//! parts; see gap note in `docs/MODES.md`.)

use std::collections::BTreeMap;
use std::fmt;

use crate::crypto::Algorithm;
use crate::transaction::sign::{parse_pushes, push_data};

/// `OP_DROP ×5, OP_TRUE` — the shared carrier redeem script.
pub const REDEEM_SCRIPT: [u8; 6] = [0x75, 0x75, 0x75, 0x75, 0x75, 0x51];

/// Canonical carrier P2SH scriptPubKey (identical for all PQ algorithms).
pub const CARRIER_SPK: [u8; 23] = [
    0xa9, 0x14, 0x9b, 0x40, 0x28, 0x03, 0x55, 0x55, 0x11, 0xd1, 0x5d, 0x81, 0x20, 0x7d, 0x3e, 0x2c,
    0xb3, 0xe6, 0xbc, 0x36, 0x5e, 0x0e, 0x87,
];

pub const CHUNK_MAX: usize = 520;
pub const CHUNKS_PER_PART: usize = 3;
pub const PART_CAPACITY: usize = CHUNK_MAX * CHUNKS_PER_PART; // 1560
pub const HDR_VERSION: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CarrierError {
    /// Unknown TAG8 (carries the raw bytes for diagnostics, not secrets).
    UnknownTag(Vec<u8>),
    Malformed(String),
    /// Part-set problems: missing/duplicate index, total mismatch…
    PartSet(String),
}

impl fmt::Display for CarrierError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownTag(t) => write!(f, "unknown carrier tag: {}", hex::encode(t)),
            Self::Malformed(m) => write!(f, "malformed carrier data: {m}"),
            Self::PartSet(m) => write!(f, "carrier part-set error: {m}"),
        }
    }
}

impl std::error::Error for CarrierError {}

/// Minimum parts needed for `full_len` bytes (each part holds ≤1560 B).
pub fn expected_parts(full_len: usize) -> u8 {
    full_len.div_ceil(PART_CAPACITY).max(1) as u8
}

/// One carrier part: three chunk payloads (each ≤520 B; trailing ones may be
/// empty when the part is short).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarrierPart {
    pub algorithm: Algorithm,
    pub index: u8,
    pub total: u8,
    pub pk_len: usize,
    pub full_len: usize,
    pub chunks: [Vec<u8>; CHUNKS_PER_PART],
}

impl CarrierPart {
    /// Concatenated chunk bytes of this part (unpadded).
    pub fn data(&self) -> Vec<u8> {
        let mut d = Vec::new();
        for c in &self.chunks {
            d.extend_from_slice(c);
        }
        d
    }
}

fn tag8_to_algorithm(tag8: &[u8]) -> Result<Algorithm, CarrierError> {
    match tag8 {
        b"FLC1FULL" => Ok(Algorithm::Falcon512),
        b"DIL2FULL" => Ok(Algorithm::Dilithium2),
        b"RCG4FULL" => Ok(Algorithm::RaccoonG44),
        _ => Err(CarrierError::UnknownTag(tag8.to_vec())),
    }
}

/// Split `FULL = pk || sig` into carrier parts (each ≤1560 B over 3 chunks).
pub fn chunk_full(
    algorithm: Algorithm,
    pk: &[u8],
    sig: &[u8],
) -> Result<Vec<CarrierPart>, CarrierError> {
    if !algorithm.is_pq() {
        return Err(CarrierError::Malformed(
            "ecdsa has no carrier encoding".to_string(),
        ));
    }
    let mut full = Vec::with_capacity(pk.len() + sig.len());
    full.extend_from_slice(pk);
    full.extend_from_slice(sig);
    if full.len() > u16::MAX as usize || pk.len() > u16::MAX as usize {
        return Err(CarrierError::Malformed(format!(
            "FULL too large for HDR8 u16: {} bytes",
            full.len()
        )));
    }
    let total = expected_parts(full.len());
    let mut parts = Vec::with_capacity(total as usize);
    for (index, window) in full.chunks(PART_CAPACITY).enumerate() {
        let mut chunks: [Vec<u8>; CHUNKS_PER_PART] = [Vec::new(), Vec::new(), Vec::new()];
        for (i, piece) in window.chunks(CHUNK_MAX).enumerate() {
            chunks[i] = piece.to_vec();
        }
        parts.push(CarrierPart {
            algorithm,
            index: index as u8,
            total,
            pk_len: pk.len(),
            full_len: full.len(),
            chunks,
        });
    }
    Ok(parts)
}

/// Build the 8-byte HDR8 for a part.
pub fn build_hdr8(part: &CarrierPart) -> [u8; 8] {
    let pk = part.pk_len as u16;
    let full = part.full_len as u16;
    [
        HDR_VERSION,
        part.index,
        part.total,
        0x00,
        (pk >> 8) as u8,
        pk as u8,
        (full >> 8) as u8,
        full as u8,
    ]
}

/// Build the push-only reveal scriptSig for one part:
/// `<TAG8><HDR8><CHUNK0><CHUNK1><CHUNK2><redeem>`.
pub fn build_part_scriptsig(part: &CarrierPart) -> Vec<u8> {
    let tag8 = part.algorithm.carrier_tag8().unwrap();
    let hdr = build_hdr8(part);
    let mut s = Vec::new();
    push_data(&mut s, tag8);
    push_data(&mut s, &hdr);
    for c in &part.chunks {
        push_data(&mut s, c);
    }
    push_data(&mut s, &REDEEM_SCRIPT);
    s
}

/// Parse a reveal scriptSig back into a [`CarrierPart`].
pub fn parse_part_scriptsig(script_sig: &[u8]) -> Result<CarrierPart, CarrierError> {
    let pushes = parse_pushes(script_sig)
        .ok_or_else(|| CarrierError::Malformed("scriptSig is not push-only".to_string()))?;
    if pushes.len() != 6 {
        return Err(CarrierError::Malformed(format!(
            "carrier scriptSig has {} pushes, want 6",
            pushes.len()
        )));
    }
    let algorithm = tag8_to_algorithm(&pushes[0])?;
    if pushes[1].len() != 8 {
        return Err(CarrierError::Malformed(format!(
            "HDR8 length {}, want 8",
            pushes[1].len()
        )));
    }
    let hdr = &pushes[1];
    if hdr[0] != HDR_VERSION || hdr[3] != 0x00 {
        return Err(CarrierError::Malformed(format!(
            "HDR8 version/reserved bytes {:02x}/{:02x}",
            hdr[0], hdr[3]
        )));
    }
    for (i, c) in pushes[2..5].iter().enumerate() {
        if c.len() > CHUNK_MAX {
            return Err(CarrierError::Malformed(format!(
                "CHUNK{i} length {}, max {CHUNK_MAX}",
                c.len()
            )));
        }
    }
    if pushes[5].as_slice() != REDEEM_SCRIPT {
        return Err(CarrierError::Malformed(
            "redeem script mismatch".to_string(),
        ));
    }
    Ok(CarrierPart {
        algorithm,
        index: hdr[1],
        total: hdr[2],
        pk_len: u16::from_be_bytes([hdr[4], hdr[5]]) as usize,
        full_len: u16::from_be_bytes([hdr[6], hdr[7]]) as usize,
        chunks: [pushes[2].clone(), pushes[3].clone(), pushes[4].clone()],
    })
}

/// Reassemble FULL from parsed parts: validates index/total/tag/length
/// consistency, orders by index, concatenates, truncates to `full_len`, and
/// splits into `(pk, sig)`.
pub fn reassemble(parts: &[CarrierPart]) -> Result<(Vec<u8>, Vec<u8>), CarrierError> {
    if parts.is_empty() {
        return Err(CarrierError::PartSet("no carrier parts".to_string()));
    }
    let first = &parts[0];
    let mut by_index: BTreeMap<u8, &CarrierPart> = BTreeMap::new();
    for p in parts {
        if p.algorithm != first.algorithm
            || p.total != first.total
            || p.pk_len != first.pk_len
            || p.full_len != first.full_len
        {
            return Err(CarrierError::PartSet("mixed part headers".to_string()));
        }
        if p.index >= p.total {
            return Err(CarrierError::PartSet(format!(
                "part index {} >= total {}",
                p.index, p.total
            )));
        }
        if by_index.insert(p.index, p).is_some() {
            return Err(CarrierError::PartSet(format!("duplicate part {}", p.index)));
        }
    }
    if by_index.len() != first.total as usize {
        let have: Vec<u8> = by_index.keys().copied().collect();
        return Err(CarrierError::PartSet(format!(
            "have {}/{} parts (indexes {have:?})",
            by_index.len(),
            first.total
        )));
    }
    let mut full = Vec::new();
    for p in by_index.values() {
        full.extend_from_slice(&p.data());
    }
    if full.len() < first.full_len {
        return Err(CarrierError::PartSet(format!(
            "concatenated {} bytes < full_len {}",
            full.len(),
            first.full_len
        )));
    }
    full.truncate(first.full_len);
    if first.pk_len > full.len() {
        return Err(CarrierError::PartSet("pk_len exceeds full_len".to_string()));
    }
    let sig = full.split_off(first.pk_len);
    Ok((full, sig))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::hash160;

    /// Cross-check from an INDEPENDENT source: the pinned research quotes the
    /// carrier spk `a9149b40…0e87` as printed by libdogecoin `such`. Our
    /// redeem script must hash to the spk's embedded hash, and our spk builder
    /// must reproduce the exact bytes.
    #[test]
    fn redeem_hash_matches_published_carrier_spk() {
        assert_eq!(
            hex::encode(CARRIER_SPK),
            "a9149b402803555511d15d81207d3e2cb3e6bc365e0e87"
        );
        let h = hash160(&REDEEM_SCRIPT);
        assert_eq!(hex::encode(h), "9b402803555511d15d81207d3e2cb3e6bc365e0e");
        assert_eq!(crate::wallet::p2sh_script(&h), CARRIER_SPK.to_vec());
    }

    #[test]
    fn real_size_part_counts() {
        // Falcon mainnet TX_R a65bbc…: pk 897 + sig 655 -> 1 part.
        assert_eq!(expected_parts(897 + 655), 1);
        // Dilithium: 1312 + 2420 = 3732 -> 3 parts.
        assert_eq!(expected_parts(1312 + 2420), 3);
        // Raccoon: 16144 + 20768 = 36912 -> 24 parts.
        assert_eq!(expected_parts(16144 + 20768), 24);
    }

    fn roundtrip(algo: Algorithm, pk_len: usize, sig_len: usize) {
        let pk: Vec<u8> = (0..pk_len).map(|i| (i % 251) as u8).collect();
        let sig: Vec<u8> = (0..sig_len).map(|i| (i % 251 + 1) as u8).collect();
        let parts = chunk_full(algo, &pk, &sig).unwrap();
        assert_eq!(parts.len(), expected_parts(pk_len + sig_len) as usize);
        let mut parsed = Vec::new();
        for p in &parts {
            let script = build_part_scriptsig(p);
            let q = parse_part_scriptsig(&script).unwrap();
            assert_eq!(&q, p);
            parsed.push(q);
        }
        parsed.reverse(); // order must not matter
        let (pk2, sig2) = reassemble(&parsed).unwrap();
        assert_eq!((pk2, sig2), (pk, sig));
    }

    #[test]
    fn chunk_parse_reassemble_all_sizes() {
        roundtrip(Algorithm::Falcon512, 897, 655);
        roundtrip(Algorithm::Dilithium2, 1312, 2420);
        // Raccoon byte volume (24 parts) without needing the native backend.
        roundtrip(Algorithm::RaccoonG44, 16144, 20768);
        // Edge: exactly one full part, and tiny FULL.
        roundtrip(Algorithm::Falcon512, 100, 60);
        roundtrip(Algorithm::Falcon512, 1000, 560);
    }

    #[test]
    fn reassembly_rejects_gaps_mixes_dupes() {
        let pk = vec![1u8; 1312];
        let sig = vec![2u8; 2420];
        let parts = chunk_full(Algorithm::Dilithium2, &pk, &sig).unwrap();
        assert_eq!(parts.len(), 3);
        assert!(reassemble(&parts[..2]).is_err()); // missing part 2
        assert!(reassemble(&[]).is_err());
        let mut dup = vec![parts[0].clone(), parts[0].clone(), parts[1].clone()];
        dup.push(parts[2].clone());
        assert!(reassemble(&dup).is_err());
        let mut mixed = parts.clone();
        mixed[2] =
            chunk_full(Algorithm::Falcon512, &vec![3u8; 897], &vec![4u8; 655]).unwrap()[0].clone();
        assert!(reassemble(&mixed).is_err());
    }

    #[test]
    fn parse_rejects_non_carrier_scriptsigs() {
        assert!(parse_part_scriptsig(&[]).is_err());
        assert!(parse_part_scriptsig(&[0x51]).is_err()); // OP_1
                                                         // 6 pushes but wrong tag.
        let mut s = Vec::new();
        for chunk in [
            &b"ZZZZZZZZ"[..],
            &[1u8; 8][..],
            &[][..],
            &[][..],
            &[][..],
            &REDEEM_SCRIPT[..],
        ] {
            push_data(&mut s, chunk);
        }
        assert!(matches!(
            parse_part_scriptsig(&s),
            Err(CarrierError::UnknownTag(_))
        ));
        assert!(chunk_full(Algorithm::Ecdsa, &[1u8; 33], &[2u8; 64]).is_err());
    }
}

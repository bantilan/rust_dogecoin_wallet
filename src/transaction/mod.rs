//! Dogecoin transactions: templates, UTXO selection, fees (koinu integers),
//! sighash, ECDSA signing, PQ commitment + carrier reveal, tracking.
//!
//! Money is ALWAYS `i64` koinu. Byte order convention: `prev_txid` is stored
//! as the 32 bytes exactly as they appear in the serialized transaction
//! (little-endian of the display hash); [`TxTemplate::txid_hex`] returns the
//! conventional display order (reversed). Getting this backwards produces
//! valid-looking but wrong txids, so every constructor documents its order.

pub mod commit;
pub mod fees;
pub mod pair;
pub mod reveal;
pub mod sighash;
pub mod sign;
pub mod sweep;
pub mod tracking;
pub mod utxo;

use std::fmt;

use sha2::{Digest, Sha256};

use crate::crypto::Algorithm;

/// Koinu per whole DOGE (all amounts are integer koinu, never float).
pub const COIN_KOINU: i64 = 100_000_000;

/// Transaction mode: base ECDSA plus an optional PQ commitment layer, each
/// either commitment-only (TX_C) or full-reveal (TX_C + TX_R).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxMode {
    /// Plain ECDSA transaction, no PQ commitment.
    Standard,
    /// ECDSA + Falcon-512 OP_RETURN commitment (TX_C only).
    Falcon512Commit,
    /// ECDSA + Falcon-512 commitment + 1-part carrier reveal (TX_C + TX_R).
    Falcon512Reveal,
    /// ECDSA + Dilithium2 (ML-DSA-44) commitment (TX_C only).
    Dilithium2Commit,
    /// ECDSA + Dilithium2 commitment + 3-part carrier reveal.
    Dilithium2Reveal,
    /// ECDSA + Raccoon-G-44 commitment (TX_C only). Needs native lib.
    RaccoonG44Commit,
    /// ECDSA + Raccoon-G-44 commitment + 24-part carrier reveal. Needs native lib.
    RaccoonG44Reveal,
}

impl TxMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "standard" | "ecdsa" => Some(Self::Standard),
            "falcon512-commit" | "falcon-commit" => Some(Self::Falcon512Commit),
            "falcon512-reveal" | "falcon512-full" | "falcon-reveal" => Some(Self::Falcon512Reveal),
            "dilithium2-commit" | "dilithium-commit" | "mldsa44-commit" => {
                Some(Self::Dilithium2Commit)
            }
            "dilithium2-reveal" | "dilithium2-full" | "dilithium-reveal" => {
                Some(Self::Dilithium2Reveal)
            }
            "raccoong44-commit" | "raccoon-commit" => Some(Self::RaccoonG44Commit),
            "raccoong44-reveal" | "raccoong44-full" | "raccoon-reveal" => {
                Some(Self::RaccoonG44Reveal)
            }
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Falcon512Commit => "falcon512-commit",
            Self::Falcon512Reveal => "falcon512-reveal",
            Self::Dilithium2Commit => "dilithium2-commit",
            Self::Dilithium2Reveal => "dilithium2-reveal",
            Self::RaccoonG44Commit => "raccoong44-commit",
            Self::RaccoonG44Reveal => "raccoong44-reveal",
        }
    }

    /// The PQ algorithm behind this mode, if any.
    pub fn pq_algorithm(self) -> Option<Algorithm> {
        match self {
            Self::Standard => None,
            Self::Falcon512Commit | Self::Falcon512Reveal => Some(Algorithm::Falcon512),
            Self::Dilithium2Commit | Self::Dilithium2Reveal => Some(Algorithm::Dilithium2),
            Self::RaccoonG44Commit | Self::RaccoonG44Reveal => Some(Algorithm::RaccoonG44),
        }
    }

    /// True for the full-reveal variants (TX_C + TX_R).
    pub fn wants_reveal(self) -> bool {
        matches!(
            self,
            Self::Falcon512Reveal | Self::Dilithium2Reveal | Self::RaccoonG44Reveal
        )
    }

    /// False when the mode's crypto backend is unavailable in this build
    /// (Raccoon without native libdogecoin `--enable-raccoon-g`).
    pub fn is_supported(self) -> bool {
        match self.pq_algorithm() {
            None => true,
            Some(a) => crate::crypto::scheme(a).is_available(),
        }
    }
}

impl fmt::Display for TxMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone)]
pub enum TxError {
    InvalidInput(String),
    /// No canonical OP_RETURN / bad length etc. (counts only, no bytes).
    Malformed(String),
    /// Signing backend failure.
    Sign(String),
    /// Fee below the enforced floor.
    FeeTooLow {
        what: &'static str,
        paid: i64,
        floor: i64,
    },
    /// Inputs cannot cover outputs + fee.
    InsufficientFunds {
        inputs: i64,
        needed: i64,
    },
}

impl fmt::Display for TxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput(m) => write!(f, "invalid tx input: {m}"),
            Self::Malformed(m) => write!(f, "malformed transaction: {m}"),
            Self::Sign(m) => write!(f, "signing failed: {m}"),
            Self::FeeTooLow { what, paid, floor } => {
                write!(f, "{what} fee {paid} below floor {floor} koinu")
            }
            Self::InsufficientFunds { inputs, needed } => {
                write!(
                    f,
                    "insufficient funds: inputs {inputs} < needed {needed} koinu"
                )
            }
        }
    }
}

impl std::error::Error for TxError {}

impl From<crate::crypto::CryptoError> for TxError {
    fn from(e: crate::crypto::CryptoError) -> Self {
        Self::Sign(e.to_string())
    }
}

/// One transaction input. `prev_txid` is in SERIALIZATION order (little-endian
/// of the display hash). Use [`txid_hex_to_serial`] / [`serial_to_txid_hex`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    pub prev_txid: [u8; 32],
    pub vout: u32,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

impl TxIn {
    pub fn unsigned(prev_txid: [u8; 32], vout: u32) -> Self {
        Self {
            prev_txid,
            vout,
            script_sig: Vec::new(),
            sequence: 0xffff_ffff,
        }
    }
}

/// One transaction output. `value_koinu` is an integer (may be 0 for OP_RETURN).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    pub value_koinu: i64,
    pub script_pubkey: Vec<u8>,
}

/// Legacy (non-segwit — Dogecoin has no segwit) transaction template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxTemplate {
    pub version: i32,
    pub vin: Vec<TxIn>,
    pub vout: Vec<TxOut>,
    pub locktime: u32,
}

impl TxTemplate {
    pub fn new(vin: Vec<TxIn>, vout: Vec<TxOut>) -> Self {
        Self {
            version: 1,
            vin,
            vout,
            locktime: 0,
        }
    }

    /// Legacy serialization (version, varint counts, inputs, outputs, locktime).
    pub fn serialize(&self) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&self.version.to_le_bytes());
        write_compact_size(&mut b, self.vin.len() as u64);
        for i in &self.vin {
            b.extend_from_slice(&i.prev_txid);
            b.extend_from_slice(&i.vout.to_le_bytes());
            write_bytes(&mut b, &i.script_sig);
            b.extend_from_slice(&i.sequence.to_le_bytes());
        }
        write_compact_size(&mut b, self.vout.len() as u64);
        for o in &self.vout {
            b.extend_from_slice(&o.value_koinu.to_le_bytes());
            write_bytes(&mut b, &o.script_pubkey);
        }
        b.extend_from_slice(&self.locktime.to_le_bytes());
        b
    }

    /// Display-order txid bytes: `reverse(SHA256d(serialize()))`.
    pub fn txid(&self) -> [u8; 32] {
        let bytes = self.serialize();
        let first = Sha256::digest(&bytes);
        let second = Sha256::digest(first);
        let mut h: [u8; 32] = second.into();
        h.reverse();
        h
    }

    pub fn txid_hex(&self) -> String {
        hex::encode(self.txid())
    }

    pub fn serialized_len(&self) -> usize {
        self.serialize().len()
    }

    /// Sum of output values (saturating).
    pub fn total_out_koinu(&self) -> i64 {
        self.vout
            .iter()
            .map(|o| o.value_koinu)
            .fold(0, |a, b| a.saturating_add(b))
    }
}

/// Display-hex txid → serialization-order bytes.
pub fn txid_hex_to_serial(hex_str: &str) -> Result<[u8; 32], TxError> {
    let mut b = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut b)
        .map_err(|_| TxError::InvalidInput("txid is not 64 hex chars".to_string()))?;
    b.reverse();
    Ok(b)
}

/// Serialization-order bytes → display-hex txid.
pub fn serial_to_txid_hex(serial: &[u8; 32]) -> String {
    let mut b = *serial;
    b.reverse();
    hex::encode(b)
}

pub fn write_compact_size(b: &mut Vec<u8>, n: u64) {
    if n < 253 {
        b.push(n as u8);
    } else if n <= 0xffff {
        b.push(253);
        b.extend_from_slice(&(n as u16).to_le_bytes());
    } else if n <= 0xffff_ffff {
        b.push(254);
        b.extend_from_slice(&(n as u32).to_le_bytes());
    } else {
        b.push(255);
        b.extend_from_slice(&n.to_le_bytes());
    }
}

pub fn write_bytes(b: &mut Vec<u8>, data: &[u8]) {
    write_compact_size(b, data.len() as u64);
    b.extend_from_slice(data);
}

struct Cursor<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], TxError> {
        if self.pos + n > self.b.len() {
            return Err(TxError::Malformed(format!(
                "tx truncated at offset {} (need {n} bytes)",
                self.pos
            )));
        }
        let s = &self.b[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, TxError> {
        Ok(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> Result<u16, TxError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32_le(&mut self) -> Result<u32, TxError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i32_le(&mut self) -> Result<i32, TxError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i64_le(&mut self) -> Result<i64, TxError> {
        Ok(i64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn compact_size(&mut self) -> Result<u64, TxError> {
        match self.u8()? {
            n @ 0..=252 => Ok(n as u64),
            253 => Ok(self.u16_le()? as u64),
            254 => Ok(self.u32_le()? as u64),
            255 => Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap())),
        }
    }

    fn bytes(&mut self) -> Result<Vec<u8>, TxError> {
        let n = self.compact_size()? as usize;
        if n > 1_000_000 {
            return Err(TxError::Malformed(format!(
                "script/varbytes length {n} absurd"
            )));
        }
        Ok(self.take(n)?.to_vec())
    }
}

/// Parse a legacy raw transaction. Rejects trailing bytes and absurd counts.
pub fn parse_legacy(raw: &[u8]) -> Result<TxTemplate, TxError> {
    let mut c = Cursor::new(raw);
    let version = c.i32_le()?;
    let n_in = c.compact_size()? as usize;
    if n_in > 100_000 {
        return Err(TxError::Malformed(format!("vin count {n_in} absurd")));
    }
    let mut vin = Vec::with_capacity(n_in.min(1024));
    for _ in 0..n_in {
        let prev: [u8; 32] = c.take(32)?.try_into().unwrap();
        let vout = c.u32_le()?;
        let script_sig = c.bytes()?;
        let sequence = c.u32_le()?;
        vin.push(TxIn {
            prev_txid: prev,
            vout,
            script_sig,
            sequence,
        });
    }
    let n_out = c.compact_size()? as usize;
    if n_out > 100_000 {
        return Err(TxError::Malformed(format!("vout count {n_out} absurd")));
    }
    let mut vout = Vec::with_capacity(n_out.min(1024));
    for _ in 0..n_out {
        let value_koinu = c.i64_le()?;
        let script_pubkey = c.bytes()?;
        vout.push(TxOut {
            value_koinu,
            script_pubkey,
        });
    }
    let locktime = c.u32_le()?;
    if c.pos != raw.len() {
        return Err(TxError::Malformed(format!(
            "trailing {} bytes after locktime",
            raw.len() - c.pos
        )));
    }
    Ok(TxTemplate {
        version,
        vin,
        vout,
        locktime,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_names_and_support() {
        assert_eq!(TxMode::parse("standard"), Some(TxMode::Standard));
        assert_eq!(
            TxMode::parse("falcon512-reveal"),
            Some(TxMode::Falcon512Reveal)
        );
        assert_eq!(
            TxMode::parse("MLDSA44-COMMIT"),
            Some(TxMode::Dilithium2Commit)
        );
        assert_eq!(TxMode::parse("bogus"), None);
        assert!(TxMode::Standard.is_supported());
        assert!(TxMode::Falcon512Reveal.is_supported());
        assert!(TxMode::Dilithium2Commit.is_supported());
        assert_eq!(TxMode::Standard.pq_algorithm(), None);
        assert!(TxMode::RaccoonG44Reveal.wants_reveal());
        assert!(!TxMode::RaccoonG44Commit.wants_reveal());
        for m in [
            TxMode::Standard,
            TxMode::Falcon512Commit,
            TxMode::Falcon512Reveal,
            TxMode::Dilithium2Commit,
            TxMode::Dilithium2Reveal,
            TxMode::RaccoonG44Commit,
            TxMode::RaccoonG44Reveal,
        ] {
            assert_eq!(TxMode::parse(m.name()), Some(m));
        }
    }

    #[test]
    fn txid_hex_serial_roundtrip() {
        let display = "f26940627dad32d5f86c1b17f9be96bf413dbe78b181721b73677d6fe7bd81ed";
        let serial = txid_hex_to_serial(display).unwrap();
        assert_eq!(serial_to_txid_hex(&serial), display);
        assert!(txid_hex_to_serial("short").is_err());
        assert!(txid_hex_to_serial(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn serialize_parse_roundtrip_and_txid_stable() {
        let tx = TxTemplate::new(
            vec![TxIn::unsigned([0x11; 32], 3)],
            vec![
                TxOut {
                    value_koinu: 100_000_000,
                    script_pubkey: vec![0x76, 0xa9, 0x14],
                },
                TxOut {
                    value_koinu: 0,
                    script_pubkey: vec![0x6a, 0x24],
                },
            ],
        );
        let raw = tx.serialize();
        let back = parse_legacy(&raw).unwrap();
        assert_eq!(back, tx);
        assert_eq!(back.txid_hex(), tx.txid_hex());
        assert_eq!(back.txid_hex().len(), 64);
        assert_eq!(tx.total_out_koinu(), 100_000_000);
    }

    #[test]
    fn parse_rejects_truncation_trailing_absurd() {
        let tx = TxTemplate::new(vec![TxIn::unsigned([0; 32], 0)], vec![]);
        let raw = tx.serialize();
        assert!(parse_legacy(&raw[..raw.len() - 1]).is_err());
        let mut trailing = raw.clone();
        trailing.push(0x00);
        assert!(parse_legacy(&trailing).is_err());
        assert!(parse_legacy(b"").is_err());
    }
}

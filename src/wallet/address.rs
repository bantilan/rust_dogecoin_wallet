//! Dogecoin addresses: hash160 + base58check + P2PKH/P2SH scripts.
//!
//! `hash160 = RIPEMD160(SHA256(data))`; an address is
//! `base58(version_prefix || hash160 || checksum32)` where `checksum32` is the
//! first 4 bytes of `SHA256d(version || hash160)`. Prefixes come from
//! [`Network::p2pkh_prefix`](crate::config::Network::p2pkh_prefix)
//! (mainnet `0x1e`, testnet `0x71`, regtest `0x6f`).

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use super::error::WalletError;

pub const HASH160_LEN: usize = 20;
pub const CHECKSUM_LEN: usize = 4;

/// `RIPEMD160(SHA256(data))`.
pub fn hash160(data: &[u8]) -> [u8; HASH160_LEN] {
    let sha = Sha256::digest(data);
    let rip = Ripemd160::digest(sha);
    rip.into()
}

/// First 4 bytes of `SHA256(SHA256(version || hash160))` (21 bytes hashed).
fn checksum(version: u8, hash: &[u8; HASH160_LEN]) -> [u8; CHECKSUM_LEN] {
    let mut payload = [0u8; 21];
    payload[0] = version;
    payload[1..21].copy_from_slice(hash);
    let first = Sha256::digest(payload);
    let second = Sha256::digest(first);
    [second[0], second[1], second[2], second[3]]
}

/// Encode a 20-byte pubkey-hash as a base58check address for `version`.
pub fn encode_address(version: u8, hash: &[u8; HASH160_LEN]) -> String {
    let mut raw = [0u8; 25];
    raw[0] = version;
    raw[1..21].copy_from_slice(hash);
    raw[21..25].copy_from_slice(&checksum(version, hash));
    bs58::encode(raw).into_string()
}

/// Decode + verify an address. Returns `(version, hash160)`; the caller
/// checks `version` against the expected network prefix.
pub fn decode_address(addr: &str) -> Result<(u8, [u8; HASH160_LEN]), WalletError> {
    let raw = bs58::decode(addr)
        .into_vec()
        .map_err(|e| WalletError::BadAddress(format!("base58 decode failed: {e}")))?;
    if raw.len() != 25 {
        return Err(WalletError::BadAddress(format!(
            "decoded length {}, want 25",
            raw.len()
        )));
    }
    let mut hash = [0u8; HASH160_LEN];
    hash.copy_from_slice(&raw[1..21]);
    let want = checksum(raw[0], &hash);
    if raw[21..25] != want {
        return Err(WalletError::BadAddress("checksum mismatch".to_string()));
    }
    Ok((raw[0], hash))
}

/// P2PKH address for a 33-byte compressed public key.
pub fn p2pkh_address(compressed_pk: &[u8], version: u8) -> Result<String, WalletError> {
    if compressed_pk.len() != 33 || (compressed_pk[0] != 0x02 && compressed_pk[0] != 0x03) {
        return Err(WalletError::InvalidInput(
            "compressed pubkey must be 33 bytes starting with 02/03".to_string(),
        ));
    }
    Ok(encode_address(version, &hash160(compressed_pk)))
}

/// Standard 25-byte P2PKH scriptPubKey: `76 a9 14 <20> 88 ac`.
pub fn p2pkh_script(pubkey_hash: &[u8; HASH160_LEN]) -> Vec<u8> {
    let mut s = Vec::with_capacity(25);
    s.extend_from_slice(&[0x76, 0xa9, 0x14]);
    s.extend_from_slice(pubkey_hash);
    s.extend_from_slice(&[0x88, 0xac]);
    s
}

/// Standard 23-byte P2SH scriptPubKey: `a9 14 <20> 87`.
pub fn p2sh_script(script_hash: &[u8; HASH160_LEN]) -> Vec<u8> {
    let mut s = Vec::with_capacity(23);
    s.extend_from_slice(&[0xa9, 0x14]);
    s.extend_from_slice(script_hash);
    s.push(0x87);
    s
}

/// Parse a P2PKH scriptPubKey back to its 20-byte hash. `None` if not P2PKH.
pub fn parse_p2pkh_script(script: &[u8]) -> Option<[u8; HASH160_LEN]> {
    if script.len() != 25 || script[0..3] != [0x76, 0xa9, 0x14] || script[23..25] != [0x88, 0xac] {
        return None;
    }
    let mut h = [0u8; HASH160_LEN];
    h.copy_from_slice(&script[3..23]);
    Some(h)
}

/// Parse a P2SH scriptPubKey back to its 20-byte hash. `None` if not P2SH.
pub fn parse_p2sh_script(script: &[u8]) -> Option<[u8; HASH160_LEN]> {
    if script.len() != 23 || script[0] != 0xa9 || script[1] != 0x14 || script[22] != 0x87 {
        return None;
    }
    let mut h = [0u8; HASH160_LEN];
    h.copy_from_slice(&script[2..22]);
    Some(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent oracle: secp256k1 generator G (compressed), hashed with
    /// the system `openssl` CLI (dgst -sha256 -binary | openssl ripemd160),
    /// then base58check-encoded by hand. Testnet prefix 0x71 must yield an
    /// address starting with 'n'/'m'-range testnet chars.
    #[test]
    fn generator_vector_matches_openssl_oracle() {
        let g = hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap();
        let h = hash160(&g);
        // From: echo <G-hex> | xxd -r -p | openssl dgst -sha256 -binary | openssl ripemd160
        assert_eq!(hex::encode(h), "751e76e8199196d454941c45d1b3a323f1433bd6");
        // mainnet 0x1e / testnet 0x71 encodings of that hash (base58check
        // computed with an independent python hashlib implementation).
        assert_eq!(
            encode_address(0x1e, &h),
            "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE"
        );
        assert_eq!(
            encode_address(0x71, &h),
            "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2"
        );
        let (v, back) = decode_address("nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2").unwrap();
        assert_eq!((v, back), (0x71, h));
        assert_eq!(
            p2pkh_address(&g, 0x71).unwrap(),
            "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2"
        );
    }

    #[test]
    fn bad_addresses_rejected() {
        assert!(decode_address("not!base58!!").is_err());
        assert!(decode_address("").is_err());
        // Flip last char of a valid address -> checksum failure.
        let mut bad = "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2".to_string();
        bad.pop();
        bad.push('j');
        assert!(decode_address(&bad).is_err());
        // Wrong-length payload.
        assert!(decode_address("abc").is_err());
    }

    #[test]
    fn scripts_roundtrip() {
        let h = [0x42u8; 20];
        let p2pkh = p2pkh_script(&h);
        assert_eq!(p2pkh.len(), 25);
        assert_eq!(parse_p2pkh_script(&p2pkh), Some(h));
        assert_eq!(parse_p2pkh_script(&p2pkh[..24]), None);
        let p2sh = p2sh_script(&h);
        assert_eq!(p2sh.len(), 23);
        assert_eq!(parse_p2sh_script(&p2sh), Some(h));
        assert_eq!(parse_p2sh_script(&p2pkh), None);
        assert_eq!(parse_p2pkh_script(&p2sh), None);
    }
}

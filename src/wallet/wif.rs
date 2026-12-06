//! WIF private-key parsing (upstream: libdogecoin `src/key.c` +
//! `src/chainparams.c` @ bf3f9df).
//!
//! Layout: `version(1) || secret(32) [|| 0x01 compressed] || checksum(4)`,
//! base58check-encoded. Secret-address versions: mainnet `0x9e` (158, WIF
//! starts with `6`/`Q`), testnet `0xf1` (241, starts with `9`/`c`), regtest
//! `0xef` (239).
//!
//! Only **compressed** WIFs are accepted: this wallet's signer and verifier
//! are compressed-pubkey-only, so an uncompressed WIF would derive an address
//! we cannot correctly spend. Refused explicitly, never silently reinterpreted.
//!
//! Secrets travel as [`SecretBytes`] (zeroized on drop) and are never logged,
//! echoed in API responses, or written to disk.

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use super::address::{hash160, p2pkh_script};
use super::error::WalletError;
use crate::config::Network;
use crate::crypto::SecretBytes;

/// WIF version byte for `network` (libdogecoin `b58prefix_secret_address`).
pub fn wif_version(network: Network) -> u8 {
    match network {
        Network::Mainnet => 0x9e,
        Network::Testnet => 0xf1,
        Network::Regtest => 0xef,
    }
}

/// A parsed compressed WIF: secret plus its derived P2PKH identity.
/// `Debug` is safe to derive: the secret prints redacted via [`SecretBytes`].
#[derive(Debug)]
pub struct WifKey {
    pub secret: SecretBytes,
    pub pubkey_compressed: [u8; 33],
    pub address: String,
    pub spk: Vec<u8>,
}

/// Parse + validate a WIF string for `network`. Rejects bad base58, bad
/// checksums, foreign-network versions, malformed lengths, invalid secrets
/// (zero / ≥ curve order), and uncompressed WIFs — each with its own message.
pub fn parse_wif(wif: &str, network: Network) -> Result<WifKey, WalletError> {
    let wif = wif.trim();
    if wif.len() < 50 {
        return Err(WalletError::InvalidInput(
            "WIF too short (want ≥50 chars)".to_string(),
        ));
    }
    let raw = bs58::decode(wif)
        .into_vec()
        .map_err(|e| WalletError::InvalidInput(format!("WIF base58 decode failed: {e}")))?;
    // 37 bytes uncompressed (1+32+4), 38 compressed (+0x01 flag).
    if raw.len() != 37 && raw.len() != 38 {
        return Err(WalletError::InvalidInput(format!(
            "WIF decoded length {}, want 37 or 38",
            raw.len()
        )));
    }
    let (payload, check) = raw.split_at(raw.len() - 4);
    let first = Sha256::digest(payload);
    let second = Sha256::digest(first);
    if check != &second[..4] {
        return Err(WalletError::InvalidInput(
            "WIF checksum mismatch".to_string(),
        ));
    }
    if payload[0] != wif_version(network) {
        return Err(WalletError::InvalidInput(
            "WIF is for another network".to_string(),
        ));
    }
    if payload.len() == 33 {
        return Err(WalletError::InvalidInput(
            "uncompressed WIF not supported (this wallet signs compressed-P2PKH \
             only); use the compressed WIF instead"
                .to_string(),
        ));
    }
    if payload[33] != 0x01 {
        return Err(WalletError::InvalidInput(
            "WIF compression flag must be 0x01".to_string(),
        ));
    }
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&payload[1..33]);
    let key = key_from_secret(sk, network, "WIF")?;
    sk.zeroize();
    Ok(key)
}

/// Parse a 64-char hex secret for `network` (same compressed-P2PKH identity
/// rules as [`parse_wif`]; the Sweep page offers both formats).
pub fn parse_secret_hex(hex_str: &str, network: Network) -> Result<WifKey, WalletError> {
    let hex_str = hex_str.trim();
    let mut sk = [0u8; 32];
    hex::decode_to_slice(hex_str, &mut sk).map_err(|_| {
        WalletError::InvalidInput("secret must be 64 hex chars (32 bytes)".to_string())
    })?;
    let key = key_from_secret(sk, network, "hex secret")?;
    sk.zeroize();
    Ok(key)
}

/// Shared identity derivation: curve check + compressed pubkey + P2PKH address.
/// `what` names the input format for error messages.
fn key_from_secret(sk: [u8; 32], network: Network, what: &str) -> Result<WifKey, WalletError> {
    let pk = crate::crypto::ecdsa::public_compressed_from_secret(&sk)
        .map_err(|e| WalletError::InvalidInput(format!("{what} invalid: {e}")))?;
    let secret = SecretBytes::new(sk.to_vec());
    let h = hash160(&pk);
    let address = super::address::encode_address(network.p2pkh_prefix(), &h);
    let spk = p2pkh_script(&h);
    Ok(WifKey {
        secret,
        pubkey_compressed: pk,
        address,
        spk,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent oracle: python hashlib/base58 implementation (no shared code).
    // Secret 1 → generator pubkey 0279be… (SEC2) → openssl-verified addresses
    // DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE (mainnet) /
    // nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2 (testnet).
    const MAINNET_C1: &str = "QNcdLVw8fHkixm6NNyN6nVwxKek4u7qrioRbQmjxac5TVoTtZuot";
    const MAINNET_U1: &str = "6J8csdv3eDrnJcpSEb4shfjMh2JTiG9MKzC1Yfge4Y4GyUsjdM6";
    const TESTNET_C1: &str = "cejxntqoC3o8qiC8HG8DrwoNyiRDBrMCEU8QrUVpLKdXsGy8LpTM";
    const REGTEST_C1: &str = "cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA";

    #[test]
    fn generator_wif_decodes_to_known_identity() {
        let k = parse_wif(MAINNET_C1, Network::Mainnet).unwrap();
        assert_eq!(
            hex::encode(k.pubkey_compressed),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        assert_eq!(k.address, "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE");
        assert_eq!(k.spk.len(), 25);
        let t = parse_wif(TESTNET_C1, Network::Testnet).unwrap();
        assert_eq!(t.address, "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2");
        // Regtest shares the testnet secret-1 pubkey, regtest 0x6f address.
        let r = parse_wif(REGTEST_C1, Network::Regtest).unwrap();
        assert_eq!(r.pubkey_compressed, k.pubkey_compressed);
        let (v, _) = super::super::address::decode_address(&r.address).unwrap();
        assert_eq!(v, 0x6f);
    }

    #[test]
    fn hex_secret_matches_wif_identity() {
        let hex1 = format!("{}{}", "00".repeat(31), "01");
        let k = parse_secret_hex(&hex1, Network::Mainnet).unwrap();
        assert_eq!(k.address, "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE");
        assert_eq!(
            hex::encode(k.pubkey_compressed),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
        // Uppercase + surrounding whitespace accepted.
        let k2 =
            parse_secret_hex(&format!("  {}  ", hex1.to_uppercase()), Network::Mainnet).unwrap();
        assert_eq!(k2.address, k.address);
        // Failures: non-hex, wrong length, zero secret.
        assert!(parse_secret_hex(&"zz".repeat(32), Network::Mainnet).is_err());
        assert!(parse_secret_hex("abcd", Network::Mainnet).is_err());
        assert!(parse_secret_hex("", Network::Mainnet).is_err());
        let e = parse_secret_hex(&"00".repeat(32), Network::Mainnet)
            .unwrap_err()
            .to_string();
        assert!(e.contains("invalid"), "{e}");
    }

    #[test]
    fn each_failure_mode_has_its_own_message() {
        // Foreign network.
        let e = parse_wif(MAINNET_C1, Network::Testnet)
            .unwrap_err()
            .to_string();
        assert!(e.contains("another network"), "{e}");
        // Uncompressed explicitly refused (would derive a different address).
        let e = parse_wif(MAINNET_U1, Network::Mainnet)
            .unwrap_err()
            .to_string();
        assert!(e.contains("uncompressed"), "{e}");
        // Checksum tamper: flip the last char (keeps length + base58 alphabet).
        let mut bad = MAINNET_C1.to_string();
        bad.pop();
        bad.push(if MAINNET_C1.ends_with('t') { 'u' } else { 't' });
        let e = parse_wif(&bad, Network::Mainnet).unwrap_err().to_string();
        assert!(e.contains("checksum"), "{e}");
        // Too short / bad alphabet / bad length.
        assert!(parse_wif("short", Network::Mainnet).is_err());
        assert!(parse_wif(&"0".repeat(52), Network::Mainnet).is_err());
        assert!(parse_wif("abc", Network::Mainnet).is_err());
        // Zero secret is not a valid key (crafted via python-equivalent layout).
        let mut payload = vec![0x9eu8];
        payload.extend_from_slice(&[0u8; 32]);
        payload.push(0x01);
        let first = Sha256::digest(&payload);
        let second = Sha256::digest(first);
        payload.extend_from_slice(&second[..4]);
        let zero_wif = bs58::encode(payload).into_string();
        let e = parse_wif(&zero_wif, Network::Mainnet)
            .unwrap_err()
            .to_string();
        assert!(e.contains("invalid"), "{e}");
    }
}

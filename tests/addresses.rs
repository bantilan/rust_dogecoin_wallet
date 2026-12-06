//! Stage 5 integration tests: mainnet / testnet / regtest address
//! validation, network constants, and P2PKH/P2SH script parsing.

use rust_dogecoin_wallet::config::Network;
use rust_dogecoin_wallet::wallet::{
    decode_address, encode_address, hash160, p2pkh_address, p2pkh_script, p2sh_script,
    parse_p2pkh_script, parse_p2sh_script,
};

// secp256k1 generator G (compressed).
const GENERATOR_G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

#[test]
fn network_chain_params_match_chainparams_c() {
    assert_eq!(Network::Testnet.default_port(), 44556);
    assert_eq!(Network::Testnet.magic(), [0xfc, 0xc1, 0xb7, 0xdc]);
    assert_eq!(Network::Testnet.p2pkh_prefix(), 0x71);
    assert_eq!(Network::Testnet.bip44_coin_type(), 1);
    assert_eq!(Network::Regtest.default_port(), 18332);
    assert_eq!(Network::Regtest.magic(), [0xfa, 0xbf, 0xb5, 0xda]);
    assert_eq!(Network::Regtest.p2pkh_prefix(), 0x6f);
    assert_eq!(Network::Regtest.bip44_coin_type(), 1);
    assert_eq!(Network::Mainnet.default_port(), 22556);
    assert_eq!(Network::Mainnet.magic(), [0xc0, 0xc0, 0xc0, 0xc0]);
    assert_eq!(Network::Mainnet.p2pkh_prefix(), 0x1e);
    assert_eq!(Network::Mainnet.bip44_coin_type(), 3);
    assert_eq!(Network::default(), Network::Testnet);
}

#[test]
fn generator_vectors_per_network() {
    let g = hex::decode(GENERATOR_G).unwrap();
    let h = hash160(&g);
    // hash160(G) cross-checked with the openssl CLI oracle.
    assert_eq!(hex::encode(h), "751e76e8199196d454941c45d1b3a323f1433bd6");
    // base58check encodings cross-checked with an independent Python oracle.
    assert_eq!(
        encode_address(0x1e, &h),
        "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE"
    );
    assert_eq!(
        encode_address(0x71, &h),
        "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2"
    );
    assert_eq!(
        p2pkh_address(&g, 0x71).unwrap(),
        "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2"
    );
    // Prefix classes: mainnet 'D', testnet 'm'/'n'.
    assert!("DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE".starts_with('D'));
    assert!("nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2".starts_with('n'));
}

#[test]
fn decode_validates_network_prefix() {
    // The CLI flow: decode, then compare the version byte to the active network.
    let (v, _) = decode_address("nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2").unwrap();
    assert_eq!(v, Network::Testnet.p2pkh_prefix());
    assert_ne!(v, Network::Mainnet.p2pkh_prefix());
    let (v, _) = decode_address("DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE").unwrap();
    assert_eq!(v, Network::Mainnet.p2pkh_prefix());
    assert_ne!(v, Network::Testnet.p2pkh_prefix());
    // Regtest prefix decodes distinctly.
    let h = hash160(&hex::decode(GENERATOR_G).unwrap());
    let reg = encode_address(Network::Regtest.p2pkh_prefix(), &h);
    let (v, back) = decode_address(&reg).unwrap();
    assert_eq!((v, back), (0x6f, h));
}

#[test]
fn malformed_addresses_rejected() {
    assert!(decode_address("").is_err());
    assert!(decode_address("not!base58!!").is_err());
    assert!(decode_address("abc").is_err()); // too short
    assert!(decode_address(&"1".repeat(60)).is_err()); // too long
                                                       // Checksum flip on an otherwise valid address.
    let mut bad = "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2".to_string();
    bad.pop();
    bad.push('j');
    assert!(decode_address(&bad).is_err());
    // Whitespace is not trimmed: rejected.
    assert!(decode_address(" nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2").is_err());
    assert!(decode_address("nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2\n").is_err());
}

#[test]
fn p2pkh_address_validates_pubkey_shape() {
    let g = hex::decode(GENERATOR_G).unwrap();
    assert!(p2pkh_address(&g, 0x71).is_ok());
    assert!(p2pkh_address(&g[..32], 0x71).is_err()); // short
    assert!(p2pkh_address(&[0x04u8; 33], 0x71).is_err()); // bad prefix byte
    assert!(p2pkh_address(&[], 0x71).is_err());
}

#[test]
fn scripts_build_and_parse() {
    let h = [0x42u8; 20];
    let p2pkh = p2pkh_script(&h);
    assert_eq!(
        p2pkh,
        hex::decode("76a914424242424242424242424242424242424242424288ac").unwrap()
    );
    assert_eq!(parse_p2pkh_script(&p2pkh), Some(h));
    let p2sh = p2sh_script(&h);
    assert_eq!(p2sh.len(), 23);
    assert_eq!(parse_p2sh_script(&p2sh), Some(h));
    // Cross negatives + truncation.
    assert_eq!(parse_p2sh_script(&p2pkh), None);
    assert_eq!(parse_p2pkh_script(&p2sh), None);
    assert_eq!(parse_p2pkh_script(&p2pkh[..24]), None);
    assert_eq!(parse_p2sh_script(&p2sh[..22]), None);
    assert_eq!(parse_p2pkh_script(&[]), None);
    assert_eq!(parse_p2sh_script(&[]), None);
    // Mutated opcodes rejected.
    let mut bad = p2pkh.clone();
    bad[0] = 0x75;
    assert_eq!(parse_p2pkh_script(&bad), None);
    let mut bad = p2sh.clone();
    bad[22] = 0x86;
    assert_eq!(parse_p2sh_script(&bad), None);
}

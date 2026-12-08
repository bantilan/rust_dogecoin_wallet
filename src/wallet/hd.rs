//! Versioned address derivation: legacy custom chain + BIP32/BIP44 HD.
//!
//! - [`Derivation::Legacy`]: the original
//!   `SHA256("dogecoin-pq-wallet/ecdsa-v1" || seed || be32(index) ||
//!   be32(attempt))` chain, byte-for-byte unchanged (pinned in
//!   `wallet::tests::legacy_vectors_pinned`). Receive keys keep the
//!   original domain; change keys use a separate domain
//!   (`.../ecdsa-change-v1`), so the two branches can never collide even
//!   with overlapping indices.
//! - [`Derivation::Bip44`]: standard BIP32/BIP44 HD from the same 32-byte
//!   seed: master `HMAC-SHA512("Bitcoin seed", seed)`, then
//!   `m/44'/coin'/0'/chain/index` with `coin = 3` (mainnet) or `1`
//!   (testnet/regtest, see [`Network::bip44_coin_type`](crate::config::Network::bip44_coin_type)),
//!   `chain = 0` (receive) or `1` (change). Only private derivation is
//!   implemented (this wallet always holds the seed); no xpub export.
//!
//! Versions are recorded per wallet and never reinterpreted: an old wallet
//! keeps deriving exactly what it always derived.

use std::fmt;

use hmac::{Hmac, Mac};
use sha2::Sha512;

use super::error::WalletError;
use crate::config::Network;
use crate::crypto::{ecdsa, SecretBytes};

/// Address derivation scheme recorded per wallet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Derivation {
    /// Original custom chain (default; all pre-HD wallets).
    #[default]
    Legacy,
    /// BIP32/BIP44 HD (`m/44'/coin'/0'/chain/index`).
    Bip44,
}

impl Derivation {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "legacy" | "v1" | "custom" => Some(Self::Legacy),
            "bip44" | "bip32" | "hd" | "v2" => Some(Self::Bip44),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Legacy => "legacy",
            Self::Bip44 => "bip44",
        }
    }
}

impl fmt::Display for Derivation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Address purpose (receive/change branches; `Imported` reserved for
/// foreign keys such as sweep sources, which this wallet never stores).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AddressPurpose {
    #[default]
    Receive,
    Change,
    Imported,
}

impl AddressPurpose {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "receive" | "recv" | "external" => Some(Self::Receive),
            "change" | "internal" => Some(Self::Change),
            "imported" | "foreign" | "watch" => Some(Self::Imported),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Change => "change",
            Self::Imported => "imported",
        }
    }

    /// BIP44 chain level (`0` receive, `1` change). `Imported` has no
    /// chain (foreign keys are not derived).
    pub fn bip44_chain(self) -> Option<u32> {
        match self {
            Self::Receive => Some(0),
            Self::Change => Some(1),
            Self::Imported => None,
        }
    }
}

impl fmt::Display for AddressPurpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

const LEGACY_RECV_DOMAIN: &[u8] = b"dogecoin-pq-wallet/ecdsa-v1";
const LEGACY_CHANGE_DOMAIN: &[u8] = b"dogecoin-pq-wallet/ecdsa-change-v1";

/// Legacy secret key for `(purpose, index)`. The receive branch is exactly
/// [`super::derive_ecdsa_sk`]; change uses a separate domain.
pub fn derive_legacy_sk(
    seed: &SecretBytes,
    purpose: AddressPurpose,
    index: u32,
) -> Result<[u8; 32], WalletError> {
    let domain = match purpose {
        AddressPurpose::Receive => LEGACY_RECV_DOMAIN,
        AddressPurpose::Change => LEGACY_CHANGE_DOMAIN,
        AddressPurpose::Imported => {
            return Err(WalletError::InvalidInput(
                "imported keys are not derived".to_string(),
            ))
        }
    };
    for attempt in 0u32..256 {
        let mut h = sha2::Sha256::new();
        use sha2::Digest;
        h.update(domain);
        h.update(seed.as_bytes());
        h.update(index.to_be_bytes());
        h.update(attempt.to_be_bytes());
        let candidate: [u8; 32] = h.finalize().into();
        if ecdsa::public_compressed_from_secret(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(WalletError::Crypto(
        "legacy derivation failed 256 attempts (unreachable)".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// BIP32 (private derivation only)
// ---------------------------------------------------------------------------

const BIP32_SEED_KEY: &[u8] = b"Bitcoin seed";
const HARDENED: u32 = 0x8000_0000;

type HmacSha512 = Hmac<Sha512>;

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut m = HmacSha512::new_from_slice(key).expect("hmac takes any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Extended private key (raw 32-byte secret + 32-byte chain code).
#[derive(Clone)]
struct Xpriv {
    sk: [u8; 32],
    chain: [u8; 32],
}

impl Xpriv {
    fn master(seed: &[u8]) -> Result<Self, WalletError> {
        let i = hmac_sha512(BIP32_SEED_KEY, seed);
        let mut sk = [0u8; 32];
        let mut chain = [0u8; 32];
        sk.copy_from_slice(&i[..32]);
        chain.copy_from_slice(&i[32..]);
        if ecdsa::public_compressed_from_secret(&sk).is_err() {
            return Err(WalletError::Crypto(
                "bip32 master key invalid (unreachable for random seeds)".to_string(),
            ));
        }
        Ok(Self { sk, chain })
    }

    /// Private child key derivation (CKDpriv), hardened and normal.
    fn child(&self, index: u32) -> Result<Self, WalletError> {
        let mut data = Vec::with_capacity(37);
        if index >= HARDENED {
            data.push(0x00);
            data.extend_from_slice(&self.sk);
        } else {
            let pk = ecdsa::public_compressed_from_secret(&self.sk)
                .map_err(|_| WalletError::Crypto("bip32 parent key invalid".to_string()))?;
            data.extend_from_slice(&pk);
        }
        data.extend_from_slice(&index.to_be_bytes());
        let i = hmac_sha512(&self.chain, &data);
        let mut il = [0u8; 32];
        let mut chain = [0u8; 32];
        il.copy_from_slice(&i[..32]);
        chain.copy_from_slice(&i[32..]);
        let tweak = secp256k1::Scalar::from_be_bytes(il).map_err(|_| {
            WalletError::Crypto("bip32 derived tweak out of range (retry next index)".to_string())
        })?;
        let parent =
            secp256k1::SecretKey::from_byte_array(self.sk).expect("parent checked at construction");
        let child = parent.add_tweak(&tweak).map_err(|_| {
            WalletError::Crypto("bip32 derived key invalid (retry next index)".to_string())
        })?;
        Ok(Self {
            sk: child.secret_bytes(),
            chain,
        })
    }
}

/// BIP44 secret key: `m/44'/coin'/0'/chain/index`.
pub fn derive_bip44_sk(
    seed: &SecretBytes,
    network: Network,
    purpose: AddressPurpose,
    index: u32,
) -> Result<[u8; 32], WalletError> {
    if index >= HARDENED {
        return Err(WalletError::InvalidInput(
            "bip44 index must be below 2^31".to_string(),
        ));
    }
    let chain = purpose
        .bip44_chain()
        .ok_or_else(|| WalletError::InvalidInput("imported keys are not derived".to_string()))?;
    let coin = network.bip44_coin_type();
    let mut k = Xpriv::master(seed.as_bytes())?;
    for level in [44 | HARDENED, coin | HARDENED, HARDENED, chain, index] {
        k = k.child(level)?;
    }
    Ok(k.sk)
}

/// Secret key for `(derivation, purpose, index)`.
pub fn derive_sk(
    seed: &SecretBytes,
    network: Network,
    derivation: Derivation,
    purpose: AddressPurpose,
    index: u32,
) -> Result<[u8; 32], WalletError> {
    match derivation {
        Derivation::Legacy => derive_legacy_sk(seed, purpose, index),
        Derivation::Bip44 => derive_bip44_sk(seed, network, purpose, index),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_roundtrip() {
        assert_eq!(Derivation::parse("legacy"), Some(Derivation::Legacy));
        assert_eq!(Derivation::parse("BIP44"), Some(Derivation::Bip44));
        assert_eq!(Derivation::parse("nope"), None);
        assert_eq!(Derivation::default(), Derivation::Legacy);
        assert_eq!(
            AddressPurpose::parse("change"),
            Some(AddressPurpose::Change)
        );
        assert_eq!(
            AddressPurpose::parse("RECEIVE"),
            Some(AddressPurpose::Receive)
        );
        assert_eq!(AddressPurpose::parse("nope"), None);
        assert_eq!(AddressPurpose::Receive.bip44_chain(), Some(0));
        assert_eq!(AddressPurpose::Change.bip44_chain(), Some(1));
        assert_eq!(AddressPurpose::Imported.bip44_chain(), None);
    }

    #[test]
    fn legacy_receive_matches_historic_chain_and_change_differs() {
        let seed = SecretBytes::new(vec![0x42u8; 32]);
        // Receive branch is byte-identical to the historic function.
        for i in [0u32, 1, 63] {
            assert_eq!(
                derive_legacy_sk(&seed, AddressPurpose::Receive, i).unwrap(),
                super::super::derive_ecdsa_sk(&seed, i).unwrap()
            );
            // Change branch never collides with receive at any index.
            let c = derive_legacy_sk(&seed, AddressPurpose::Change, i).unwrap();
            for j in [0u32, 1, 63] {
                assert_ne!(
                    c,
                    super::super::derive_ecdsa_sk(&seed, j).unwrap(),
                    "change[{i}] == receive[{j}]"
                );
            }
        }
        assert!(derive_legacy_sk(&seed, AddressPurpose::Imported, 0).is_err());
    }

    /// Decode an xprv/xpub (Base58Check, 78-byte payload): returns
    /// `(chain_code, key33)` with checksum verified. `key33` is `0x00||sk`
    /// for xprv, compressed pubkey for xpub.
    fn decode_xkey(s: &str) -> ([u8; 32], [u8; 33]) {
        use sha2::Digest;
        let raw = bs58::decode(s).into_vec().expect("xkey is base58");
        assert_eq!(raw.len(), 82, "xkey is 78 payload + 4 checksum bytes");
        let check = sha2::Sha256::digest(sha2::Sha256::digest(&raw[..78]));
        assert_eq!(&check[..4], &raw[78..], "xkey checksum");
        let mut chain = [0u8; 32];
        let mut key = [0u8; 33];
        chain.copy_from_slice(&raw[13..45]);
        key.copy_from_slice(&raw[45..78]);
        (chain, key)
    }

    /// Assert our derived chain matches an (xpub, xprv) pair: secret and
    /// chain code against the xprv, compressed pubkey against the xpub.
    fn assert_chain(k: &Xpriv, xpub: &str, xprv: &str) {
        let (chain, priv33) = decode_xkey(xprv);
        let (_, pub33) = decode_xkey(xpub);
        assert_eq!(priv33[0], 0x00, "xprv key prefix");
        assert_eq!(&k.sk, &priv33[1..], "secret mismatch for {xprv}");
        assert_eq!(&k.chain, &chain, "chain-code mismatch for {xprv}");
        let pk = crate::crypto::ecdsa::public_compressed_from_secret(&k.sk).unwrap();
        assert_eq!(&pk, &pub33, "pubkey mismatch for {xpub}");
    }

    /// BIP32 official test vector 1 (xkeys transcribed from the spec).
    #[test]
    fn bip32_vector_1() {
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let m = Xpriv::master(&seed).unwrap();
        assert_chain(
            &m,
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
        );
        let m0h = m.child(HARDENED).unwrap();
        assert_chain(
            &m0h,
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw",
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
        );
        let m0h1 = m0h.child(1).unwrap();
        assert_chain(
            &m0h1,
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ",
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
        );
        let m0h12h = m0h1.child(2 | HARDENED).unwrap();
        assert_chain(
            &m0h12h,
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5",
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
        );
        let m0h12h2 = m0h12h.child(2).unwrap();
        assert_chain(
            &m0h12h2,
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV",
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
        );
        let deep = m0h12h2.child(1_000_000_000).unwrap();
        assert_chain(
            &deep,
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy",
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
        );
    }

    /// BIP32 official test vector 2 (xkeys transcribed from the spec).
    #[test]
    fn bip32_vector_2() {
        let seed = hex::decode(
            "fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542",
        )
        .unwrap();
        let m = Xpriv::master(&seed).unwrap();
        assert_chain(
            &m,
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U",
        );
        let m0 = m.child(0).unwrap();
        assert_chain(
            &m0,
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH",
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
        );
        let m0max = m0.child(2147483647 | HARDENED).unwrap();
        assert_chain(
            &m0max,
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a",
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
        );
        let m0max1 = m0max.child(1).unwrap();
        assert_chain(
            &m0max1,
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon",
            "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
        );
    }

    /// BIP32 official test vector 3: leading-zero retention (from the spec).
    #[test]
    fn bip32_vector_3() {
        let seed = hex::decode(
            "4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be",
        )
        .unwrap();
        let m = Xpriv::master(&seed).unwrap();
        assert_chain(
            &m,
            "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6",
        );
        let m0h = m.child(HARDENED).unwrap();
        assert_chain(
            &m0h,
            "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y",
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
        );
    }

    #[test]
    fn bip44_paths_differ_by_network_chain_and_index() {
        let seed = SecretBytes::new(vec![0x42u8; 32]);
        let main_recv =
            derive_bip44_sk(&seed, Network::Mainnet, AddressPurpose::Receive, 0).unwrap();
        let main_chg = derive_bip44_sk(&seed, Network::Mainnet, AddressPurpose::Change, 0).unwrap();
        let test_recv =
            derive_bip44_sk(&seed, Network::Testnet, AddressPurpose::Receive, 0).unwrap();
        let main_recv1 =
            derive_bip44_sk(&seed, Network::Mainnet, AddressPurpose::Receive, 1).unwrap();
        assert_ne!(main_recv, main_chg);
        assert_ne!(main_recv, test_recv);
        assert_ne!(main_recv, main_recv1);
        // Deterministic.
        assert_eq!(
            main_recv,
            derive_bip44_sk(&seed, Network::Mainnet, AddressPurpose::Receive, 0).unwrap()
        );
        // No overlap with the legacy branch for the same seed.
        assert_ne!(
            main_recv,
            derive_legacy_sk(&seed, AddressPurpose::Receive, 0).unwrap()
        );
        assert!(derive_bip44_sk(&seed, Network::Mainnet, AddressPurpose::Imported, 0).is_err());
        assert!(
            derive_bip44_sk(&seed, Network::Mainnet, AddressPurpose::Receive, HARDENED).is_err()
        );
    }
}

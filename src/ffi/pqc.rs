//! Post-quantum keys: `pqc_falcon.h`, `pqc_dilithium.h`, `pqc_raccoon.h`.
//!
//! Gates: Falcon-512 + Dilithium2 require USE_LIBOQS
//! (`--enable-liboqs`); Raccoon-G-44 is IN-TREE (`src/raccoon_g/`, NOT
//! liboqs) and requires USE_RACCOON_G + gmp/mpfr.
//!
//! Sizes: Falcon pk897/sk1281/sig~652-752; Dilithium2 (=ML-DSA-44 on modern
//! liboqs) pk1312/sk2560/sig2420; Raccoon-G-44 pk16144/sk32272/sig20768.
//! Callers free `pk`/`sk`/`sig` out-buffers with `dogecoin_free`.

use super::types::*;

pub const DOGECOIN_PQC_FALCON_TAG: &[u8; 4] = b"FLC1";
pub const DOGECOIN_PQC_DILITHIUM_TAG: &[u8; 4] = b"DIL2";
pub const DOGECOIN_PQC_RACCOON_TAG: &[u8; 4] = b"RCG4";
pub const DOGECOIN_PQC_COMMIT_LEN: usize = 32;
pub const DOGECOIN_PQC_RACCOON_CHAINCODE_LEN: usize = 32;

extern "C" {
    // ---- Falcon-512 (USE_LIBOQS) ----
    pub fn dogecoin_falcon512_keypair(
        pk: *mut *mut u8,
        pk_len: *mut usize,
        sk: *mut *mut u8,
        sk_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_falcon512_sign(
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *mut *mut u8,
        sig_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_falcon512_verify(
        pk: *const u8,
        pk_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_falcon512_commit_bytes(
        pk: *const u8,
        pk_len: usize,
        sig: *const u8,
        sig_len: usize,
        commit32: *mut Uint256,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_falcon512_commit(
        tx: *mut DogecoinTx,
        commit32: *const Uint256,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_extract_falcon512_commit(
        tx: *const DogecoinTx,
        out_commit32: *mut Uint256,
    ) -> DogecoinBool;

    // ---- Dilithium2 / ML-DSA-44 (USE_LIBOQS) ----
    pub fn dogecoin_dilithium2_keypair(
        pk: *mut *mut u8,
        pk_len: *mut usize,
        sk: *mut *mut u8,
        sk_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_dilithium2_sign(
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *mut *mut u8,
        sig_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_dilithium2_verify(
        pk: *const u8,
        pk_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_dilithium2_commit_bytes(
        pk: *const u8,
        pk_len: usize,
        signature: *const u8,
        signature_len: usize,
        commit32: *mut Uint256,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_dilithium2_commit(
        tx: *mut DogecoinTx,
        commit32: *const Uint256,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_extract_dilithium2_commit(
        tx: *const DogecoinTx,
        out_commit32: *mut Uint256,
    ) -> DogecoinBool;

    // ---- Raccoon-G-44 (USE_RACCOON_G, in-tree) ----
    pub fn dogecoin_raccoong44_is_available() -> DogecoinBool;
    pub fn dogecoin_raccoong44_keypair(
        pk: *mut *mut u8,
        pk_len: *mut usize,
        sk: *mut *mut u8,
        sk_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_raccoong44_sign(
        sk: *const u8,
        sk_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *mut *mut u8,
        sig_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_raccoong44_verify(
        pk: *const u8,
        pk_len: usize,
        msg: *const u8,
        msg_len: usize,
        sig: *const u8,
        sig_len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_raccoong44_commit_bytes(
        pk: *const u8,
        pk_len: usize,
        signature: *const u8,
        signature_len: usize,
        commit32: *mut Uint256,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_raccoong44_commit(
        tx: *mut DogecoinTx,
        commit32: *const Uint256,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_extract_raccoong44_commit(
        tx: *const DogecoinTx,
        out_commit32: *mut Uint256,
    ) -> DogecoinBool;
    pub fn dogecoin_raccoong44_hd_derive_priv(
        parent_sk: *const u8,
        parent_sk_len: usize,
        parent_pk: *const u8,
        parent_pk_len: usize,
        chaincode: *const Uint256,
        index: u32,
        hardened: DogecoinBool,
        child_sk: *mut *mut u8,
        child_sk_len: *mut usize,
        child_pk: *mut *mut u8,
        child_pk_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_raccoong44_hd_derive_pub(
        parent_pk: *const u8,
        parent_pk_len: usize,
        chaincode: *const Uint256,
        index: u32,
        child_pk: *mut *mut u8,
        child_pk_len: *mut usize,
    ) -> DogecoinBool;
}

/// Supported PQ algorithms (CLI `--algorithm` values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqAlgorithm {
    Falcon512,
    Dilithium2,
    RaccoonG44,
}

impl PqAlgorithm {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "falcon512" | "falcon-512" | "falcon" => Some(Self::Falcon512),
            "dilithium2" | "dilithium" | "ml-dsa-44" | "mldsa44" => Some(Self::Dilithium2),
            "raccoong44" | "raccoon-g-44" | "raccoon" => Some(Self::RaccoonG44),
            _ => None,
        }
    }

    /// OP_RETURN 4-byte tag.
    pub fn tag(self) -> &'static [u8; 4] {
        match self {
            Self::Falcon512 => DOGECOIN_PQC_FALCON_TAG,
            Self::Dilithium2 => DOGECOIN_PQC_DILITHIUM_TAG,
            Self::RaccoonG44 => DOGECOIN_PQC_RACCOON_TAG,
        }
    }

    /// 8-byte carrier TAG8.
    pub fn carrier_tag8(self) -> &'static [u8; 8] {
        match self {
            Self::Falcon512 => b"FLC1FULL",
            Self::Dilithium2 => b"DIL2FULL",
            Self::RaccoonG44 => b"RCG4FULL",
        }
    }

    /// Expected carrier part count: Falcon 1, Dilithium 3, Raccoon 24.
    pub fn part_total(self) -> u8 {
        match self {
            Self::Falcon512 => 1,
            Self::Dilithium2 => 3,
            Self::RaccoonG44 => 24,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Falcon512 => "falcon512",
            Self::Dilithium2 => "dilithium2",
            Self::RaccoonG44 => "raccoong44",
        }
    }
}

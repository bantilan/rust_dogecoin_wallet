//! Keys/addresses: `include/dogecoin/key.h`, `chainparams.h` bits.

use super::chainparams::DogecoinChainparams;
use super::types::*;
use std::os::raw::{c_char, c_int};

/// `struct dogecoin_key_` — 32-byte privkey.
#[repr(C)]
pub struct DogecoinKey {
    pub privkey: [u8; DOGECOIN_ECKEY_PKEY_LENGTH],
}

/// `struct dogecoin_pubkey_` — compressed flag + 65-byte slot.
#[repr(C)]
pub struct DogecoinPubkey {
    pub compressed: DogecoinBool,
    pub pubkey: [u8; DOGECOIN_ECKEY_UNCOMPRESSED_LENGTH],
}

extern "C" {
    // ---- key.h ----
    pub fn dogecoin_privkey_init(privkey: *mut DogecoinKey);
    pub fn dogecoin_privkey_is_valid(privkey: *const DogecoinKey) -> DogecoinBool;
    pub fn dogecoin_privkey_cleanse(privkey: *mut DogecoinKey);
    pub fn dogecoin_privkey_gen(privkey: *mut DogecoinKey) -> DogecoinBool;
    pub fn dogecoin_privkey_verify_pubkey(
        privkey: *mut DogecoinKey,
        pubkey: *mut DogecoinPubkey,
    ) -> DogecoinBool;
    pub fn dogecoin_privkey_encode_wif(
        privkey: *const DogecoinKey,
        chain: *const DogecoinChainparams,
        privkey_wif: *mut c_char,
        strsize_inout: *mut usize,
    );
    pub fn dogecoin_privkey_decode_wif(
        privkey_wif: *const c_char,
        chain: *const DogecoinChainparams,
        privkey: *mut DogecoinKey,
    ) -> DogecoinBool;
    pub fn dogecoin_pubkey_init(pubkey: *mut DogecoinPubkey);
    pub fn dogecoin_pubkey_get_length(ch_header: c_char) -> u32;
    pub fn dogecoin_pubkey_is_valid(pubkey: *const DogecoinPubkey) -> DogecoinBool;
    pub fn dogecoin_pubkey_cleanse(pubkey: *mut DogecoinPubkey);
    pub fn dogecoin_pubkey_from_key(privkey: *const DogecoinKey, pubkey_inout: *mut DogecoinPubkey);
    pub fn dogecoin_pubkey_get_hash160(pubkey: *const DogecoinPubkey, hash160: *mut Uint160);
    pub fn dogecoin_pubkey_get_hex(
        pubkey: *const DogecoinPubkey,
        str_: *mut c_char,
        strsize: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_key_sign_hash(
        privkey: *const DogecoinKey,
        hash: *const Uint256,
        sigout: *mut u8,
        outlen: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_key_sign_hash_compact(
        privkey: *const DogecoinKey,
        hash: *const Uint256,
        sigout: *mut u8,
        outlen: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_key_sign_hash_compact_recoverable(
        privkey: *const DogecoinKey,
        hash: *const Uint256,
        sigout: *mut u8,
        outlen: *mut usize,
        recid: *mut c_int,
    ) -> DogecoinBool;
    pub fn dogecoin_key_sign_hash_compact_recoverable_fcomp(
        privkey: *const DogecoinKey,
        hash: *const Uint256,
        sigout: *mut u8,
        outlen: *mut usize,
        recid: *mut c_int,
    ) -> DogecoinBool;
    pub fn dogecoin_key_recover_pubkey(
        sig: *const u8,
        hash: *const Uint256,
        recid: c_int,
        pubkey: *mut DogecoinPubkey,
    ) -> DogecoinBool;
    pub fn dogecoin_pubkey_verify_sig(
        pubkey: *const DogecoinPubkey,
        hash: *const Uint256,
        sigder: *mut u8,
        len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_pubkey_verify_sigcmp(
        pubkey: *const DogecoinPubkey,
        hash: *const Uint256,
        sigcmp: *mut u8,
    ) -> DogecoinBool;
    pub fn dogecoin_pubkey_getaddr_p2pkh(
        pubkey: *const DogecoinPubkey,
        chain: *const DogecoinChainparams,
        addrout: *mut c_char,
    ) -> DogecoinBool;
    /// WIF helpers (`is_testnet`: 0/1).
    pub fn getWifEncodedPrivKey(
        privkey: *const [u8; DOGECOIN_ECKEY_PKEY_LENGTH],
        is_testnet: DogecoinBool,
        privkey_wif: *mut c_char,
        strsize_wif: *mut usize,
    );
    pub fn getDecodedPrivKeyWif(
        privkey_wif: *const c_char,
        is_testnet: DogecoinBool,
        privkey: *mut [u8; DOGECOIN_ECKEY_PKEY_LENGTH],
    ) -> c_int;
}

//! Core C types from `include/dogecoin/dogecoin.h` + opaque handles.

use std::os::raw::{c_char, c_int, c_uchar, c_void};

/// `dogecoin_bool` is uint8_t (NOT C bool). 0 = false, nonzero = true.
pub type DogecoinBool = u8;
pub type Uint256 = [u8; 32];
pub type Uint160 = [u8; 20];

pub const DOGECOIN_ECKEY_PKEY_LENGTH: usize = 32;
pub const DOGECOIN_ECKEY_COMPRESSED_LENGTH: usize = 33;
pub const DOGECOIN_ECKEY_UNCOMPRESSED_LENGTH: usize = 65;
pub const PRIVKEYWIFLEN: usize = 53;
pub const P2PKHLEN: usize = 35;
pub const SCRIPTPUBKEYLEN: usize = 51;

/// Opaque `cstring` (cstr.h). Always behind a pointer.
#[repr(C)]
pub struct CStringFFI {
    _opaque: [u8; 0],
}

/// Opaque transaction types (tx.h).
#[repr(C)]
pub struct DogecoinTx {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct DogecoinTxIn {
    _opaque: [u8; 0],
}
#[repr(C)]
pub struct DogecoinTxOut {
    _opaque: [u8; 0],
}

/// Opaque PSBT (psbt.h).
#[repr(C)]
pub struct DogecoinPsbt {
    _opaque: [u8; 0],
}

extern "C" {
    // cstr.h
    pub fn cstr_new(init_str: *const c_char) -> *mut CStringFFI;
    pub fn cstr_new_sz(sz: usize) -> *mut CStringFFI;
    pub fn cstr_new_buf(buf: *const c_void, sz: usize) -> *mut CStringFFI;
    pub fn cstr_new_cstr(copy_str: *const CStringFFI) -> *mut CStringFFI;
    pub fn cstr_free(s: *mut CStringFFI, free_buf: c_int);
    // mem.h — caller frees PQ key/sig buffers and carrier_buf with this.
    pub fn dogecoin_free(ptr: *mut c_void);
    // ecc.h — context init/teardown for in-tree secp256k1.
    pub fn dogecoin_ecc_start();
    pub fn dogecoin_ecc_stop();
    pub fn dogecoin_ecc_verify_privatekey(private_key: *const u8) -> DogecoinBool;
    pub fn dogecoin_ecc_verify_pubkey(
        public_key: *const u8,
        compressed: DogecoinBool,
    ) -> DogecoinBool;
    pub fn dogecoin_ecc_sign(
        private_key: *const u8,
        hash: *const c_uchar,
        sigder: *mut c_uchar,
        outlen: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_ecc_verify_sig(
        public_key: *const u8,
        compressed: DogecoinBool,
        hash: *const c_uchar,
        sigder: *mut c_uchar,
        siglen: usize,
    ) -> DogecoinBool;
}

pub fn to_bool(v: DogecoinBool) -> bool {
    v != 0
}

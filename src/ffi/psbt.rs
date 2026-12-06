//! PSBT six-role API (BIP174): `include/dogecoin/psbt.h`.
//!
//! Chain: create -> input_set_utxo -> sign -> finalize -> extract.
//! (Mirrors the `psbt_*` such subcommands found in such.c but missing from
//! tools.md.)

use super::key::DogecoinKey;
use super::types::*;
use std::os::raw::c_char;

extern "C" {
    pub fn dogecoin_psbt_new() -> *mut DogecoinPsbt;
    pub fn dogecoin_psbt_free(psbt: *mut DogecoinPsbt);
    pub fn dogecoin_psbt_create(tx: *const DogecoinTx) -> *mut DogecoinPsbt;
    pub fn dogecoin_psbt_serialize(psbt: *const DogecoinPsbt) -> *mut CStringFFI;
    pub fn dogecoin_psbt_deserialize(
        data: *const u8,
        len: usize,
        out: *mut *mut DogecoinPsbt,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_to_base64(psbt: *const DogecoinPsbt) -> *mut c_char;
    pub fn dogecoin_psbt_from_base64(
        b64: *const c_char,
        out: *mut *mut DogecoinPsbt,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_to_hex(psbt: *const DogecoinPsbt) -> *mut c_char;
    pub fn dogecoin_psbt_from_hex(hex: *const c_char, out: *mut *mut DogecoinPsbt) -> DogecoinBool;
    pub fn dogecoin_psbt_input_set_utxo(
        psbt: *mut DogecoinPsbt,
        idx: usize,
        utxo: *const DogecoinTx,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_input_set_redeemscript(
        psbt: *mut DogecoinPsbt,
        idx: usize,
        script: *const u8,
        len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_input_set_sighash(
        psbt: *mut DogecoinPsbt,
        idx: usize,
        sighash_type: u32,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_input_add_keypath(
        psbt: *mut DogecoinPsbt,
        idx: usize,
        pubkey: *const u8,
        pubkey_len: usize,
        fingerprint: u32,
        path: *const u32,
        path_len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_output_set_redeemscript(
        psbt: *mut DogecoinPsbt,
        idx: usize,
        script: *const u8,
        len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_output_add_keypath(
        psbt: *mut DogecoinPsbt,
        idx: usize,
        pubkey: *const u8,
        pubkey_len: usize,
        fingerprint: u32,
        path: *const u32,
        path_len: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_sign(psbt: *mut DogecoinPsbt, privkey: *const DogecoinKey)
        -> DogecoinBool;
    pub fn dogecoin_psbt_sign_input(
        psbt: *mut DogecoinPsbt,
        idx: usize,
        privkey: *const DogecoinKey,
    ) -> DogecoinBool;
    pub fn dogecoin_psbt_combine(dst: *mut DogecoinPsbt, src: *const DogecoinPsbt) -> DogecoinBool;
    pub fn dogecoin_psbt_finalize(psbt: *mut DogecoinPsbt) -> DogecoinBool;
    pub fn dogecoin_psbt_finalize_input(psbt: *mut DogecoinPsbt, idx: usize) -> DogecoinBool;
    pub fn dogecoin_psbt_extract(psbt: *const DogecoinPsbt) -> *mut DogecoinTx;
    pub fn dogecoin_psbt_is_valid(psbt: *const DogecoinPsbt) -> DogecoinBool;
    pub fn dogecoin_psbt_is_finalized(psbt: *const DogecoinPsbt) -> DogecoinBool;
}

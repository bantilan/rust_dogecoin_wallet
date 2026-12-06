//! Transactions: `include/dogecoin/tx.h` (+ `transaction.h` registry notes).
//!
//! Key facts: `dogecoin_tx_sighash32` is built UNCONDITIONALLY (doc's
//! --enable-liboqs tag is wrong); final ECDSA sign via `dogecoin_tx_sign_input`.

use super::chainparams::DogecoinChainparams;
use super::key::DogecoinKey;
use super::types::*;
use std::os::raw::{c_char, c_int};

/// `enum dogecoin_tx_sign_result` (tx.h).
pub const DOGECOIN_SIGN_UNKNOWN: c_int = 0;
pub const DOGECOIN_SIGN_INVALID_KEY: c_int = -2;
pub const DOGECOIN_SIGN_NO_KEY_MATCH: c_int = -3;
pub const DOGECOIN_SIGN_SIGHASH_FAILED: c_int = -4;
pub const DOGECOIN_SIGN_OK: c_int = 1;

extern "C" {
    // ---- tx lifecycle / ser ----
    pub fn dogecoin_tx_new() -> *mut DogecoinTx;
    pub fn dogecoin_tx_free(tx: *mut DogecoinTx);
    pub fn dogecoin_tx_copy(dest: *mut DogecoinTx, src: *const DogecoinTx);
    pub fn dogecoin_tx_deserialize(
        tx_serialized: *const u8,
        inlen: usize,
        tx: *mut DogecoinTx,
        consumed_length: *mut usize,
    ) -> c_int;
    pub fn dogecoin_tx_serialize(s: *mut CStringFFI, tx: *const DogecoinTx);
    pub fn dogecoin_tx_hash(tx: *const DogecoinTx, hashout: *mut Uint256);

    // ---- sighash ----
    pub fn dogecoin_tx_sighash(
        tx_to: *const DogecoinTx,
        from_pubkey: *const CStringFFI,
        in_num: usize,
        hashtype: c_int,
        hash: *mut Uint256,
    ) -> DogecoinBool;
    /// 32-byte sighash used as the PQ message32. Always available.
    pub fn dogecoin_tx_sighash32(
        tx_to: *const DogecoinTx,
        from_pubkey: *const CStringFFI,
        in_num: usize,
        hashtype: c_int,
        out32: *mut Uint256,
    ) -> DogecoinBool;

    // ---- outputs (amounts are int64 koinu) ----
    pub fn dogecoin_tx_add_address_out(
        tx: *mut DogecoinTx,
        chain: *const DogecoinChainparams,
        amount: i64,
        address: *const c_char,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_p2sh_hash160_out(
        tx: *mut DogecoinTx,
        amount: i64,
        hash160: *const Uint160,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_p2pkh_hash160_out(
        tx: *mut DogecoinTx,
        amount: i64,
        hash160: *const Uint160,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_p2pkh_out(
        tx: *mut DogecoinTx,
        amount: i64,
        pubkey: *const super::key::DogecoinPubkey,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_data_out(
        tx: *mut DogecoinTx,
        amount: i64,
        data: *const u8,
        datalen: usize,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_puzzle_out(
        tx: *mut DogecoinTx,
        amount: i64,
        puzzle: *const u8,
        puzzlelen: usize,
    ) -> DogecoinBool;

    // ---- signing ----
    pub fn dogecoin_tx_is_coinbase(tx: *mut DogecoinTx) -> DogecoinBool;
    pub fn dogecoin_tx_sign_result_to_str(result: c_int) -> *const c_char;
    pub fn dogecoin_tx_sign_input(
        tx_in_out: *mut DogecoinTx,
        script: *const CStringFFI,
        privkey: *const DogecoinKey,
        inputindex: usize,
        sighashtype: c_int,
        sigcompact_out: *mut u8,
        sigder_out: *mut u8,
        sigder_len: *mut usize,
    ) -> c_int;

    // ---- script/address helpers ----
    pub fn getAddrFromScriptPubKey(
        script_pubkey_hex: *const c_char,
        is_testnet: DogecoinBool,
        p2pkh_address: *mut c_char,
    ) -> c_int;
    pub fn getAddrFromPubkeyHash(
        pubkey_hash: *const c_char,
        is_testnet: DogecoinBool,
        p2pkh_address: *mut c_char,
    ) -> c_int;

    // ---- working-tx registry (transaction.h; scriptable subset) ----
    // NOTE: `transaction` CLI op is an interactive menu only — NOT scriptable.
    // Opaque handle type is declared here for completeness.
    pub fn start_transaction() -> c_int;
    pub fn add_utxo(txindex: c_int, hex_utxo_txid: *mut c_char, vout: c_int) -> c_int;
    pub fn add_output(
        txindex: c_int,
        destinationaddress: *mut c_char,
        amount: *mut c_char,
    ) -> c_int;
    pub fn get_raw_transaction(txindex: c_int) -> *mut c_char;
    pub fn clear_transaction(txindex: c_int);
    pub fn sign_raw_transaction(
        inputindex: c_int,
        incomingrawtx: *mut c_char,
        scripthex: *mut c_char,
        sighashtype: c_int,
        privkey: *mut c_char,
    ) -> c_int;
}

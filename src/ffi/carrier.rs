//! PQC carrier (commit/reveal): `include/dogecoin/pqc_carrier.h`.
//!
//! TX_C: OP_RETURN `6a24 <tag4> <commit32>` + P2SH carrier outs (redeem
//! `757575757551` = OP_DROP×5 OP_TRUE, spk
//! `a9149b402803555511d15d81207d3e2cb3e6bc365e0e87`).
//! TX_R: each vin scriptSig
//! `<TAG8><HDR8><CHUNK0><CHUNK1><CHUNK2><redeem>`; HDR8 =
//! ver01/part_idx/part_total/rsv00/pklenBE/fullLenBE. Chunks <= 520 B.

use super::types::*;

pub const DOGECOIN_PQC_CARRIER_MAX_CHUNKS: usize = 3;
pub const DOGECOIN_PQC_CARRIER_CHUNK_MAX: usize = 520;
pub const DOGECOIN_PQC_CARRIER_HDR_LEN: usize = 8;
pub const DOGECOIN_PQC_CARRIER_TAG_LEN: usize = 8;

/// `dogecoin_pqc_algo_t` discriminant.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DogecoinPqcAlgo {
    Falcon = 0,
    Dilithium = 1,
    RaccoonG = 2,
}

pub type Tag8 = [u8; DOGECOIN_PQC_CARRIER_TAG_LEN];

extern "C" {
    pub fn dogecoin_pqc_carrier_build_redeemscript(
        out_redeem: *mut *mut CStringFFI,
    ) -> DogecoinBool;
    pub fn dogecoin_pqc_carrier_build_p2sh_scriptpubkey(
        redeem: *const CStringFFI,
        out_spk: *mut *mut CStringFFI,
    ) -> DogecoinBool;
    pub fn dogecoin_pqc_carrier_build_part_scriptsig(
        tag8: *const Tag8,
        part_index: u8,
        part_total: u8,
        pk_len: u16,
        full_len: u16,
        part_data: *const u8,
        part_data_len: usize,
        redeem: *const CStringFFI,
        out_scriptsig: *mut *mut CStringFFI,
    ) -> DogecoinBool;
    pub fn dogecoin_pqc_carrier_parse_part_scriptsig(
        scriptsig: *const CStringFFI,
        out_tag8: *mut Tag8,
        out_part_index: *mut u8,
        out_part_total: *mut u8,
        out_pk_len: *mut u16,
        out_full_len: *mut u16,
        out_part_data: *mut *mut u8,
        out_part_data_len: *mut usize,
        out_redeem: *mut *mut CStringFFI,
    ) -> DogecoinBool;
    pub fn dogecoin_tx_add_pqc_carrier_outputs(
        tx: *mut DogecoinTx,
        carrier_spk: *const CStringFFI,
        value: u64,
        part_total: u8,
    ) -> DogecoinBool;
    pub fn dogecoin_pqc_carrier_extract_scriptsig(
        tx: *const DogecoinTx,
        out_algo: *mut DogecoinPqcAlgo,
        out_pk: *mut *const u8,
        out_pk_len: *mut usize,
        out_sig: *mut *const u8,
        out_sig_len: *mut usize,
        out_vin_index: *mut usize,
        carrier_buf: *mut *mut u8,
        carrier_buf_len: *mut usize,
    ) -> DogecoinBool;
    pub fn dogecoin_pqc_carrier_verify_reveal(
        algo: DogecoinPqcAlgo,
        txc_raw: *const u8,
        txc_raw_len: usize,
        pk: *const u8,
        pk_len: usize,
        sig: *const u8,
        sig_len: usize,
        out_sighash: *mut Uint256,
    ) -> DogecoinBool;
}

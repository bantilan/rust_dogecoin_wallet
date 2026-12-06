//! Chain params: `include/dogecoin/chainparams.h` + `src/chainparams.c:32-87`.
//!
//! Pinned values: main 22556/c0c0c0c0/0x1e, testnet3 44556/fcc1b7dc/0x71,
//! regtest 18332/fabfb5da/0x6f.

use super::types::*;
use std::os::raw::{c_char, c_int};

#[repr(C)]
pub struct DogecoinDnsSeed {
    pub domain: [c_char; 256],
}

#[repr(C)]
pub struct DogecoinChainparams {
    pub chainname: [c_char; 32],
    pub b58prefix_pubkey_address: u8,
    pub b58prefix_script_address: u8,
    pub bech32_hrp: [c_char; 5],
    pub b58prefix_secret_address: u8,
    pub b58prefix_bip32_privkey: u32,
    pub b58prefix_bip32_pubkey: u32,
    pub netmagic: [u8; 4],
    pub genesisblockhash: Uint256,
    pub genesisblockchainwork: Uint256,
    pub default_port: c_int,
    pub dnsseeds: [DogecoinDnsSeed; 8],
    pub strict_id: DogecoinBool,
    pub auxpow_id: DogecoinBool,
    pub pow_limit: Uint256,
    pub minimumchainwork: Uint256,
}

extern "C" {
    pub static dogecoin_chainparams_main: DogecoinChainparams;
    pub static dogecoin_chainparams_test: DogecoinChainparams;
    pub static dogecoin_chainparams_regtest: DogecoinChainparams;

    pub fn chain_from_b58_prefix(address: *const c_char) -> *const DogecoinChainparams;
    pub fn chain_from_b58_prefix_bool(address: *mut c_char) -> c_int;
    pub fn isTestnetFromB58Prefix(address: *const c_char) -> DogecoinBool;
    pub fn isMainnetFromB58Prefix(address: *const c_char) -> DogecoinBool;
}

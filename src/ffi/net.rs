//! P2P broadcast: `include/dogecoin/net.h`.
//!
//! There is NO dogecoind JSON-RPC client in libdogecoin — broadcast goes
//! over P2P (`broadcast_tx`/`broadcast_raw_tx`, cf. sendtx.c:166-168).
//! REST (`rest.c`) is a server only. Broadcasts always require explicit
//! confirmation; tests must never auto-broadcast on mainnet.

use super::chainparams::DogecoinChainparams;
use super::types::*;
use std::os::raw::{c_char, c_int};

extern "C" {
    pub fn broadcast_tx(
        chain: *const DogecoinChainparams,
        tx: *const DogecoinTx,
        ips: *const c_char,
        maxpeers: c_int,
        timeout: c_int,
        debug: DogecoinBool,
    ) -> DogecoinBool;
    pub fn broadcast_raw_tx(
        chain: *const DogecoinChainparams,
        raw_hex_tx: *const c_char,
    ) -> DogecoinBool;
}

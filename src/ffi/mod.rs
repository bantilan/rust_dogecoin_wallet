//! Raw FFI bindings to libdogecoin C APIs (pinned: branch 0.1.5-dev @ bf3f9df).
//!
//! These declarations mirror `include/dogecoin/*.h` exactly; no `#[link]`
//! attribute is attached here — `build.rs` emits the link directives only
//! when a native lib is found, so Stage-1 builds pass with FFI stubs.
//!
//! Source refs (all paths under the pinned libdogecoin checkout):
//! - types: `include/dogecoin/dogecoin.h` (dogecoin_bool=u8, uint256/uint160)
//! - keys: `include/dogecoin/key.h`, `ecc.h`
//! - chain: `include/dogecoin/chainparams.h`, `src/chainparams.c:32-87`
//! - tx: `include/dogecoin/tx.h`, `transaction.h`
//! - PQ: `include/dogecoin/pqc_{falcon,dilithium,raccoon,carrier}.h`
//! - net: `include/dogecoin/net.h` (P2P broadcast; NO dogecoind RPC client)
//! - PSBT: `include/dogecoin/psbt.h` (six-role BIP174 API)

pub mod carrier;
pub mod chainparams;
pub mod key;
pub mod net;
pub mod pqc;
pub mod psbt;
pub mod tx;
pub mod types;

// Re-export serves linked builds (`crypto::ffi_backend`) and later stages;
// allow the stub-build unused-import warning rather than cfg-gating it.
#[allow(unused_imports)]
pub use types::*;

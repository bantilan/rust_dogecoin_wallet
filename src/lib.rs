//! rust-dogecoin-wallet library root.
//!
//! Testnet default; mainnet requires explicit opt-in. The binary
//! (`src/main.rs`) is a thin CLI over these modules; integration tests in
//! `tests/` link this library.
//!
//! Security rules: Argon2id + AEAD-sealed keys at rest, integer koinu, no
//! secret logging, no credentials to the frontend, CSRF + session auth on
//! mutating API routes, explicit broadcast confirmation, and no mainnet
//! auto-broadcast (kill-switch `allow_mainnet_broadcast` stays false in tests).

// Staged construction: library-style API lands before its callers, so normal
// builds allow dead code. Test builds keep the lint. Drop this once all
// stages are wired.
#![cfg_attr(not(test), allow(dead_code))]

pub mod api;
pub mod benchmark;
pub mod blockchain;
pub mod carrier;
pub mod config;
pub mod crypto;
pub mod ffi;
pub mod storage;
pub mod transaction;
pub mod verification;
pub mod wallet;

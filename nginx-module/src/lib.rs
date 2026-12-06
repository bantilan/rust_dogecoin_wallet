//! nginx dynamic module for the experimental PQ Dogecoin wallet.
//!
//! [`bridge`] converts a plain request (method, URI, headers, body) into an
//! Axum response by driving the existing [`rust_dogecoin_wallet::api::router`]
//! in-process; [`module`] is the thin nginx FFI layer (directives, content
//! handler, response writer) around it.
//!
//! `module` is excluded from `cargo test`: it needs nginx symbols, so it is
//! live-tested through a real nginx instead (`test-live.sh`).

pub mod bridge;
#[cfg(not(test))]
pub mod module;

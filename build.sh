#!/usr/bin/env bash
# build.sh — build the Rust workspace. Pure-Rust build works without native
# deps (FFI stubs); export LIBDOGECOIN_DIR to link libdogecoin (see install.sh).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
if [ -n "${LIBDOGECOIN_DIR:-}" ]; then
  echo "Linking native libdogecoin from $LIBDOGECOIN_DIR"
else
  echo "No LIBDOGECOIN_DIR set: building with FFI stubs only"
fi
cargo build "$@"

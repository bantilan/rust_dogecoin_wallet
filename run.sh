#!/usr/bin/env bash
# run.sh — run the wallet server (testnet default, loopback only).
# Usage: ./run.sh [--config config.toml] [--port 8080] [--mainnet (explicit opt-in)]
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"
if [ ! -f config.toml ] && [ -f config.toml.example ]; then
  echo "NOTE: no config.toml; using defaults (testnet, 127.0.0.1:8080)."
  echo "      Copy config.toml.example -> config.toml to customize."
fi
cargo run -q -- serve "$@"

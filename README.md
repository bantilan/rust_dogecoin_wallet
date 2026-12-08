# rust-dogecoin-wallet — experimental Post-Quantum Dogecoin wallet

Rust/Axum/SQLite wallet that adds a **supplementary** post-quantum signature
layer (Falcon-512, ML-DSA-44/"dilithium2", Raccoon-G-44) on top of normal
Dogecoin ECDSA transactions, following the libdogecoin 0.1.5-dev PQ
commit/reveal design.

> **Phase-1 experiment. Testnet default. Never quantum-proof:** the PQ proofs
> are supplementary data, not consensus-enforced. Do not hold real value in
> this wallet. Mainnet needs an explicit dual opt-in, and mainnet broadcast
> has a separate kill-switch that stays off in tests.

## How it works (30 seconds)

1. Build a normal ECDSA transaction template (TX_BASE).
2. `sighash32` it, PQ-sign the digest, commit `SHA256(pk || sig)` into an
   `OP_RETURN` output (`FLC1` / `DIL2` / `RCG4` tag) → **TX_C**.
3. Optionally chunk `FULL = pk || sig` into P2SH carrier outputs and reveal
   them in follow-up inputs → **TX_R** (1 part Falcon, 3 Dilithium, 24 Raccoon).
4. Verifiers recompute the commitment and the sighash and PQ-verify offline.

See [docs/MODES.md](docs/MODES.md) for the mode matrix and the honest gap list,
and [docs/PQ_RECOVERY.md](docs/PQ_RECOVERY.md) for the commit/reveal lifecycle,
pair recovery, and test instructions. Change/exposure protection is covered
in [docs/MODES.md](docs/MODES.md) and the [implementation report](docs/CHANGE_PROTECTION.md).

## Requirements

- Rust stable (edition 2021) + Cargo.
- Pure-Rust build works out of the box (ECDSA/Falcon/ML-DSA via the
  `secp256k1`/`pqcrypto` crates; SQLite via bundled rusqlite).
- Optional native acceleration + Raccoon-G-44: `./install.sh` builds
  libdogecoin `0.1.5-dev @ bf3f9df` with `--enable-liboqs --enable-raccoon-g`
  into `.deps/` (needs git, gcc, autoconf, cmake, …). Without it, Raccoon
  paths honestly report `Unavailable` — never fake-green.

## Install / build / run

```bash
git clone <this-repo> && cd DogecoinRustWallet

./build.sh                 # cargo build (FFI stubs unless LIBDOGECOIN_DIR is set)
# optional native deps (slow, one-time):
./install.sh               # pins libdogecoin bf3f9df + liboqs 0.15.0 + GMP/MPFR
LIBDOGECOIN_DIR=$HOME/.local/dogecoin-pq-wallet ./build.sh

cp config.toml.example config.toml   # optional; sane testnet defaults built in
./run.sh                             # serve the API+UI on 127.0.0.1:8080 (testnet)
./run.sh -- --port 18080             # extra args pass through to `serve`
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/) — the UI shows a Phase-1
honesty banner. `GET /health` → `{"status":"ok"}`; `GET /api/status` reports
the network and build stage.

## CLI examples

All money is integer **koinu** (1 DOGE = 100_000_000). Passwords come from a
file or env var — never from argv, never logged.

```bash
# Wallet: Argon2id + XChaCha20-Poly1305 sealed seed in SQLite (testnet default)
export DOGECOIN_PQ_WALLET_PASSWORD='correct horse battery staple'
cargo run -q -- wallet create --name default
cargo run -q -- wallet balance

# PQ keys (public data only; secret keys never printed)
cargo run -q -- pq keygen --algorithm falcon512
cargo run -q -- pq keygen --algorithm dilithium2
cargo run -q -- pq keygen --algorithm ecdsa
cargo run -q -- pq keygen --algorithm raccoong44   # needs native lib, else exit 1

# Unsigned spend template (never auto-broadcasts)
cargo run -q -- transaction prepare --to <testnet-addr> --amount-koinu 50000000 \
  --change <change-addr> --fee-koinu 100000

# Offline verify: commitment-only, or full TX_C+TX_R reveal
cargo run -q -- transaction verify --txc-hex <TX_C> --algorithm falcon512 \
  --pk-hex <pk> --sig-hex <sig>
cargo run -q -- transaction verify --txc-hex <TX_C> --txr-hex <TX_R> \
  --algorithm dilithium2 --spk-hex <input0-spk> --carrier-total-koinu 300000000

# Real local timings (table | json | csv)
cargo run -q -- benchmark --format table
cargo run -q -- benchmark --format json --out bench.json

# Encrypted backup export / restore (envelope password SHOULD differ)
export DOGECOIN_PQ_BACKUP_PASSWORD='another strong passphrase'
cargo run -q -- wallet export --out backup.json
cargo run -q -- wallet import --input backup.json
```

## Testnet default / mainnet opt-in

Every path defaults to **testnet3** (port 44556, magic `fcc1b7dc`, addresses
`0x71`, BIP44 coin `1`). Mainnet requires **both** of these, never a default:

1. `mainnet_explicit = true` in `config.toml`, **and**
2. the `--mainnet` CLI flag.

Broadcast additionally needs an explicit confirmation object at every call
site, and mainnet broadcast needs `allow_mainnet_broadcast = true` — the
test suite asserts the refusal paths and never broadcasts on mainnet.

## Tests

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets   # all offline; no mainnet broadcast
cargo build --release
```

Integration suites in `tests/`: per-algorithm keygen/sign/verify +
invalid-signature rejection (`crypto_schemes`), commitment gen/mismatch
(`commitment`), tx serialization + sighash goldens (`tx_codec`), carrier
create/reconstruct incl. max sizes and malformed data (`carrier_codec`), fee
floors + UTXO selection (`fees_utxo`), mainnet/testnet/regtest addresses
(`addresses`), AEAD encrypt/decrypt + storage + backup restore
(`wallet_storage`), TX_C+TX_R end-to-end + broadcast gates
(`commit_reveal`), known mainnet PQ vectors as offline regression with
no broadcast (`mainnet_vectors`), the Dogechain-verified reference pair +
the wallet's own pair as byte-exact offline fixtures (`pq_reference`), and
the full pair lifecycle — adoption, sequenced broadcast, retries,
same-block confirmation, reorgs, recovery, and an end-to-end HTTP flow
(`pq_lifecycle`).

## Phase-1 limits (read before trusting anything)

- PQ proofs are **supplementary, not consensus-enforced** — a quantum attacker
  who breaks ECDSA still breaks the base layer. "Never quantum-proof."
- **Raccoon-G-44 needs native libdogecoin** (`./install.sh` +
  `--enable-raccoon-g`); otherwise its modes report unavailable.
- Wallet derivation is **not BIP32/BIP39** (`SHA256(domain‖seed‖index)`); no
  mnemonic import, no hardware-wallet support.
- Chain data: the **Electrum** backend (`ssl://`, mainnet genesis verified)
  gives indexed address lookup (`/api/address/lookup`), UTXO sync for owned
  addresses (`/api/utxo/sync`, plus `/api/utxo/sync-all` over receive
  indices with a gap-limit stop), tx fetch, broadcast, and height. The
  dashboard auto-refreshes every 30s while visible. The Sweep page spends
  a pasted compressed WIF key's whole balance into a chosen owned receive
  address (preview → build+sign → explicit broadcast; WIF never stored).
  Core RPC has
  no address index; P2P broadcast/scan is a stub until the native lib is
  linked. Third-party chain data is untrusted — verify before acting on it.
- Loopback-only bind enforced; API has session + CSRF protection but this
  is still experimental software — testnet only. Outbound chain calls
  support https (verified certs); the UI itself serves plain http.
- A max-length 752-byte Falcon signature spills to a 2-part reveal (upstream
  assumes 1 part); chunking is dynamic so it still verifies.
- Raccoon reveals cost ~100M koinu in fees at current floors; carrier outputs
  are 1 DOGE each.

## Layout

```text
src/
  main.rs            CLI (wallet | pq | transaction | benchmark | serve)
  lib.rs             library root (integration tests link this)
  config.rs          testnet-default config + dual mainnet opt-in
  crypto/            ECDSA + Falcon-512 + Dilithium2 + Raccoon-G-44 backends
  wallet/            Argon2id KDF, AEAD seal, addresses, derivation
  storage/           SQLite wallets/addresses/utxos/txs/pq_pairs + encrypted backups
  transaction/       templates, fees, UTXO selection, sighash, sign, TX_C/TX_R, pair lifecycle
  carrier/           P2SH chunk codec + reveal scriptSig parse/reassemble
  blockchain/        Mock / Core-RPC / Electrum / P2P-stub / third-party + gates, retries, Dogechain check
  verification/      8-status commitment/reveal verifier (offline)
  benchmark/         real Instant timings, JSON + CSV export
  api/               Axum routes + session/CSRF auth + QR SVG
  ffi/               raw libdogecoin C bindings (linked only when installed)
static/              single-page UI (vanilla JS, 9 tabs incl. PQ Pairs, honesty banner)
tests/               11 integration suites incl. pq_reference + pq_lifecycle (all offline)
docs/MODES.md        mode matrix + fee floors + lifecycle states + known gaps
docs/PQ_RECOVERY.md  root cause, recovery steps, new-transaction test plan
install.sh build.sh run.sh   native deps / build / serve wrappers
nginx-module/        nginx dynamic module (same API+UI in-process; see its README)
```

# Automatic Fresh Change + Quantum Exposure Protection — implementation report

> Exposure here means *public-key visibility*. Nothing in this feature
> makes Dogecoin quantum-proof, and supplementary PQ signatures remain
> unenforced by consensus. The UI states this wherever exposure appears.

## 1. What was built

Every send now returns change to a fresh, never-before-used wallet address
by default. Change indices are reserved atomically per wallet (concurrent
builds never share one), persisted before signing, and recoverable after
restart/restore. Coin selection spends already-exposed UTXOs first. Each
address carries an exposure state (`hidden`/`exposed`/`unknown`, sticky
once exposed), fed by broadcast observation plus an Electrum history
rescan, surfaced in a dashboard, the Receive page, and per-address filters.
Derivation is versioned: legacy wallets are byte-identical; new wallets
may opt into BIP44 HD. Backups are v2 envelopes (wallets + addresses +
pairs) with v1 import preserved.

## 2. Modified files

- `src/wallet/hd.rs` (new): `Derivation` (legacy/bip44), `AddressPurpose`
  (receive/change/imported), legacy change branch (separate domain),
  BIP32 private CKD + BIP44 path builder, BIP32 vectors 1–3 tests.
- `src/wallet/mod.rs`: `Wallet.derivation`, `create_with_derivation`,
  `address_at_full`, `Address` purpose/derivation fields, pinned legacy
  vectors (secret chain cross-checked with python hashlib).
- `src/storage/mod.rs`: schema + `migrate()` (wallets.derivation,
  addresses PK `(wallet,purpose,idx)` + created_at/exposure/stats,
  `addr_counters`, busy timeout), `Exposure`, `StoredAddress`, address
  queries, one-way `mark_exposed`, atomic `reserve_change_index`,
  migration/allocator/stickiness/corrupt-DB tests.
- `src/storage/backup.rs`: v2 envelope (wallets + addresses + pairs),
  v1 import preserved, v1-compat tests.
- `src/transaction/utxo.rs`: `select_utxos_ranked` (exposed-first),
  `select_utxos` kept as the unranked wrapper.
- `src/config.rs`: `auto_change` (default true), `dust_threshold_koinu`
  (default 1M, wallet-side policy, validated non-negative).
- `src/api/auth.rs`: `Session.derivation` (set at login).
- `src/api/routes.rs`: version-aware ownership lookup, `fund_base` auto
  change + dust disclosure + ranked selection, preview/build response
  fields, `wallet_addresses` purposes/filters/stats, `exposure_summary`,
  `exposure_rescan`, change-aware `utxo_sync_all`, broadcast exposure
  marking, backup v2 wiring, settings allowlist, wallet-create
  derivation param, `change_scan_range`.
- `src/api/mod.rs`: `/api/exposure/*` routes.
- `src/main.rs`: CLI `--derivation`, backup v2 flows.
- `static/`: Send (optional change, preview/build change display),
  Receive (purpose selector, balances, exposure badges), dashboard
  exposure panel, settings (auto-change, dust), creation derivation
  selector, `.gray` style.
- `tests/change_protection.rs` (new, 23 tests): allocation uniqueness,
  peek-vs-reserve, allocator + HTTP races, storage-failure abort,
  zero/dust change, manual override warnings + network rejection,
  disable path, Falcon/Dilithium auto-change + refund-to-change,
  retry reuse, broadcast marking, rescan vs loopback stub (mempool
  proof + quiet clear + stickiness), summary math, ranked selection,
  BIP44 e2e, legacy/BIP44 coexistence, multi-address signing,
  address filters, restart + backup-restore recovery.
- `Cargo.toml` (+`hmac`), `config.toml.example`, `docs/MODES.md`,
  `README.md`, `tests/wallet_storage.rs` (v2 API).

## 3. Database migration

Applied automatically in `Storage::open`, all steps idempotent:
1. `wallets.derivation` added (`legacy` default).
2. `addresses` rebuilt in one transaction to PK `(wallet,purpose,idx)`
   with `created_at`/`exposure`/stat columns; legacy rows become
   `purpose='receive'`, `exposure='unknown'`.
3. Per-column guards + `addr_counters` table.
Verified by a legacy-schema fixture test and a scratch migration of a
copy of the production database (20/20 addresses, wallet, pair intact).
Old code stays compatible with the migrated schema (defaults cover it).

## 4. Security considerations

- No secrets cross new paths: sessions, backup payloads, and API
  responses carry public material only (verified by the existing
  response-secret audit shape + review of new endpoints).
- Change reservation is atomic (IMMEDIATE + busy timeout); storage
  failure aborts the build before signing; reserved-but-unbuilt gaps
  are never reused.
- Exposure is evidence-based and sticky; incomplete data stays
  `unknown`, never `hidden`; broadcast marking only fires on signed
  inputs resolving to tracked scripts.
- Dust folding is disclosed in preview + build (`dust_to_fee_koinu`,
  `effective_fee_koinu`); approved amounts are never silently changed.
- Mainnet gates untouched; all tests offline (mock + temp files +
  loopback stub); no mainnet broadcast in tests.

## 5. Test results

- `cargo fmt --check`: clean. `cargo clippy --all-targets -- -D warnings`: clean.
- `cargo test --all-targets`: 151 lib + 143 integration = 294 passed,
  0 failed (2 pre-existing ignored live tests).
- `cargo build --release`: ok.
- BIP32 vectors 1–3 pass against xkeys transcribed from the fetched
  BIP32 spec; legacy vectors pinned + hash-chain independently verified.

## 6. Backward compatibility

- Legacy derivation byte-identical (pinned test); old wallets default
  to `legacy`; old DBs migrate with data preserved; old code reads the
  migrated schema via defaults.
- v1 backups import (wallets only; rescans refill the rest).
- Manual change addresses keep working (now the advanced override);
  existing PQ pairs/retries unaffected (full prior suite green).

## 7. Remaining limitations

- Rescan needs the Electrum backend (Core RPC has no address index);
  elsewhere exposure comes from this wallet's own broadcasts.
- Rescan is capped (500 addresses, 200 txs each, most-recent-first);
  capped histories stay `unknown`, reported explicitly.
- `Imported` purpose exists in the API but nothing writes it yet
  (sweeps don't store source addresses); sweeps have no change output.
- Dust threshold is a wallet-side default (1M), not network consensus.
- Change-branch sync scans `0..next+5` (cap 1000); pathological gaps
  beyond +5 need a manual rescan window.
- Browser JS is syntax/ID-checked only (no JS runtime in this env).

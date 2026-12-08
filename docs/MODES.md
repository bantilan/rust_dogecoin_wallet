# Transaction modes and known gaps (Stage 3)

Experimental Post-Quantum Dogecoin wallet. Testnet default; mainnet only via
explicit dual opt-in (`mainnet_explicit=true` + `--mainnet`), and mainnet
broadcast additionally needs `allow_mainnet_broadcast=true`.

## Modes

Every mode is ECDSA-signed at the base layer. The PQ layer adds an OP_RETURN
commitment (`6a24 <TAG> <SHA256(pk||sig)>`) in TX_C, optionally with a P2SH
carrier reveal in TX_R. `TxMode::parse` accepts the names below.

| Mode | PQ algo | Shape | Parts | Status in this build |
|---|---|---|---|---|
| `standard` | — (ECDSA only) | plain tx | — | works |
| `falcon512-commit` | Falcon-512 | TX_C + OP_RETURN `FLC1` | — | works |
| `falcon512-reveal` | Falcon-512 | TX_C + TX_R `FLC1FULL` | 1 | works |
| `dilithium2-commit` | ML-DSA-44 (Dilithium2 label) | TX_C + OP_RETURN `DIL2` | — | works |
| `dilithium2-reveal` | ML-DSA-44 | TX_C + TX_R `DIL2FULL` | 3 | works |
| `raccoong44-commit` | Raccoon-G-44 | TX_C + OP_RETURN `RCG4` | — | needs native lib |
| `raccoong44-reveal` | Raccoon-G-44 | TX_C + TX_R `RCG4FULL` | 24 | needs native lib |

`dilithium2` means ML-DSA-44 on modern liboqs (mirrors libdogecoin
`get_dilithium2_alg_name()` probe order; a legacy-Dilithium2 variant exists in
`crypto::dilithium` for pre-rename peers). A max-length 752-byte Falcon
signature would spill `FULL` past one 1560-byte part; observed/mainnet Falcon
sigs (~652–690 B) stay in 1 part, and chunking is computed dynamically, so a
2-part Falcon reveal would still verify — it just differs from upstream's
assumed 1-part shape.

## Automatic change + exposure protection

Sends return change to a fresh auto-generated address by default
(`auto_change`, disable only deliberately). Change indices are reserved
atomically per wallet (concurrent builds never share one); previews peek,
builds reserve + persist before signing. Manual change override is
allowed with warnings for foreign or previously exposed targets. Dust
change (below `dust_threshold_koinu`, default 1M) joins the fee with
disclosure; exact-amount spends create no change output. TX_R refunds
return to the same change address; retries rebroadcast stored bytes and
never reallocate. Sweeps have no change output by design.

Address purposes: `receive` (derived ranges) and `change` (allocated
rows). Exposure states: `hidden` (no known disclosure), `exposed`
(pubkey revealed by an observed signed spend — sticky, never auto-cleared),
`unknown` (insufficient data). Broadcasts mark spent funders exposed;
`/api/exposure/rescan` (Electrum) proves or clears the rest from history
including mempool; incomplete data stays unknown, never hidden. Exposure
is key visibility only — not consensus security. Coin selection spends
exposed UTXOs first. See `/api/exposure/summary` and the dashboard panel.

Derivation versions: `legacy` (original chain, byte-pinned) and `bip44`
(`m/44'/coin'/0'/chain/index`, coin 3/1, BIP32 vectors 1–3 enforced).
The version is fixed at wallet creation; old wallets are unaffected.
Backups are v2 envelopes (wallets + addresses + pairs; v1 imports still
accepted), restoring counters so change indices are never reused.

## Hardening switches

- `disable_settings` (config `[security]` or nginx
  `dogecoin_pq_wallet_disable_settings`): blocks settings view/update and
  backup export/import over HTTP (403). Recovery is out-of-band.
- `public_endpoints` (default off; config or nginx
  `dogecoin_pq_wallet_public_endpoints`): when off, wallet/tx lists,
  benchmark and wallet creation need a login — except bootstrapping the
  very first wallet — and tx detail hides local bytes/provenance from
  strangers. Turn on only for a deliberately public explorer.

## Verification statuses (8)

`unknown`, `commitment-missing`, `commitment-match`, `commitment-mismatch`,
`reveal-partial`, `reveal-complete`, `fully-verified`, `failed`
(codes 0–7, see `verification::VerificationStatus`).

## Commit/reveal lifecycle (pair tracking)

Every `*-reveal` build runs one ordered pass (`transaction::pair`):
sighash TX_BASE → PQ-sign (once) → local PQ-verify → commit → TX_C →
ECDSA-sign → final TX_C txid → TX_R over the final outpoints (fee from the
measured size) → joint local verification → persist BOTH legs → broadcast
TX_C, then TX_R (after explicit approval) → monitor → verify.

Pairs persist in `pq_pairs` (SQLite; public material only — never PQ secret
keys) with states (`PqState::name`, snake_case):

`draft`, `pq_signature_generated`, `commitment_prepared`, `reveal_prepared`,
`ready_to_broadcast`, `commitment_broadcast`, `commitment_in_mempool`,
`reveal_broadcast`, `reveal_in_mempool`, `commitment_confirmed`,
`reveal_confirmed`, `pq_verification_pending`, `pq_verified`,
`commitment_only` (explicit `*-commit` shape only — never a silent
fallback), `reveal_failed`, `commitment_mismatch`, `pq_signature_invalid`,
`carrier_spent_unexpectedly`, `recovery_required`.

TX_C and TX_R confirm independently (both may land in the same block, as
the reference pair did in 6488607). Nothing is `pq_verified` from TX_C
alone. Reorgs demote mined legs back to mempool states.

Endpoints (see `api::routes`): `POST /api/send/broadcast-pair`
(TX_C-then-TX_R with classification + bounded backoff; TX_R never silently
skipped), `POST /api/pq/retry` (idempotent: only unseen legs), `GET
/api/pq/pending`, `GET /api/pq/status?txc_txid=&refresh=&external=`
(payment confirmation and PQ verification reported separately, plus an
optional Dogechain cross-check that can only disagree, never overrule the
local verifier), `POST /api/pq/adopt` (link pre-tracking TX_C/TX_R rows;
reuses the ORIGINAL bytes, never re-signs — a missing TX_R reports the
signature unrecoverable instead of inventing one).

Fees are computed from measured sizes (TX_R per-KB floor, TX_C floor,
1-DOGE carriers); the reference pair's 0.02 DOGE legs are NOT hardcoded.

## Fee floors (koinu integers, enforced in code)

- TX_C fee ≥ 100_000; TX_R fee ≥ 100_000 per KB (rounded up);
  carrier output ≥ 100_000_000 (1 DOGE) each.
- Guidance: Falcon reveal ≈ 2M, Dilithium ≈ 10M, Raccoon ≈ 100M koinu.

## Known gaps (honest limitations, not silent)

1. **Raccoon-G-44 needs native libdogecoin** (`--enable-raccoon-g` + GMP/MPFR
   via `./install.sh`, then rebuild). Without it, Raccoon modes report
   `Unavailable`/`unknown` — never fake-green.
2. **Wallet derivation is NOT BIP32/BIP39.** Account keys are
   `SHA256(domain || seed || index || attempt)`; deterministic but only this
   wallet re-derives them. No mnemonic import yet.
3. **Core RPC has no address index**: `utxos_for` over Core RPC is
   `Unsupported`. Use the Electrum backend instead: `electrum_url =
   "ssl://dogecoin.stackwallet.com:50022"` (mainnet genesis verified on
   every call) gives address lookup, owned-address UTXO sync, tx fetch,
   broadcast, and height. Testnet/regtest have no pinned public Electrum
   server — point at your own matching network.
4. **P2P/SPV is a stub** until the FFI scan/broadcast path is implemented and
   exercised against a native build.
5. **TLS supported (chain client only).** `core_rpc_url` / `third_party_url`
   accept `https://` (rustls + bundled Mozilla roots, always verified, no
   disable knob); verified live against `https://dogecoin-testnet.drpc.org`.
   The wallet's own web UI still serves plain http on loopback only.
6. **Backup envelope password SHOULD differ from wallet passwords** (not
   enforced). Passwords travel via file/env, never argv/config/logs.
7. **Web API auth (Stage 4, done):** session cookie (HttpOnly,
   SameSite=Strict) + CSRF header on all mutating endpoints; seeds and PQ
   secret keys stay in server memory only. Still loopback-only for the UI;
   outbound chain calls support TLS (see gap 5).
8. **No dust/relay policy beyond the floors above**; standardness is the
   network's decision at broadcast.

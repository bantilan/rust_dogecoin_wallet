# PQ pair recovery guide (commit/reveal lifecycle)

> Phase-1 experiment: PQ proofs are supplementary, not consensus-enforced.
> Never quantum-proof. Carrier outputs are publicly spendable
> (anyone-can-spend P2SH) until TX_R confirms — anyone can spend them first.

## 1. Root cause of `commitment_only` (this wallet, fixed)

The wallet's crypto was never the problem: the commitment, carrier, sighash,
and Falcon-512 codecs reproduce the Dogechain-verified reference pair
byte-for-byte (see `tests/pq_reference.rs`, which pins the upstream sighash
`b394b655…c54ba` and reaches `fully-verified` offline).

The failure was operational, in the broadcast path:

- `send_build` constructed and stored **both** TX_C and TX_R, but
  `/api/send/broadcast` sent exactly **one** tx per call and the UI pre-filled
  only the TX_C txid ("TX_R broadcast separately"). Broadcasting TX_R required
  discovering its txid and issuing a second call by hand.
- Nothing linked the two legs (two independent `txs` rows), nothing warned
  that TX_R was still pending, and the PQ payload (sig, commitment, sighash,
  outpoints) was never persisted — session-only keys vanished on restart.

So TX_C confirmed alone and Dogechain parked the proof at
`commitment_only` forever. The fix: pairs are built, jointly verified, and
persisted together; `/api/send/broadcast-pair` sends TX_C-then-TX_R in one
approved workflow; lone-TX_C broadcasts warn loudly; `/api/pq/*` tracks,
retries, and recovers.

## 2. Recovering TX_C `0c73…c6c` (commitment `c504…9592`)

Status at time of writing: TX_C confirmed (~2000 confs), carrier vout 3
**unspent** (Dogechain `spent: null`), and the original TX_R
(`4e1d…b42a`, 1676 bytes, pk 897 + sig 658) is stored in the local `txs`
table. The pair verifies `fully-verified` offline. Recovery = broadcast the
stored TX_R. No re-signing, no duplicate payment.

### Step-by-step (UI)

1. Back up first: Settings → Backup → Export (envelope password SHOULD
   differ from wallet passwords). Copy `wallet.db` aside too.
2. Serve the wallet (`./run.sh`, mainnet config as before) and log in.
3. Open **PQ Pairs** → **Adopt**: paste TX_C
   `0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c`,
   leave TX_R/spk blank (auto-found), Adopt. Expect state
   `ready_to_broadcast`, local `fully-verified`, commitment
   `c5042f6c…4f9592`.
4. **Pair detail**: paste the TX_C, tick *refresh from backend*, Check
   status. Confirm carriers read `unspent`. (If they read
   `spent_unexpectedly`, STOP: someone else spent the carriers and the
   stored TX_R can never confirm — see §4.)
5. Optionally tick *Dogechain cross-check*: expect `commitment_only` with a
   note that TX_R likely never landed — consistent with recovery.
6. **Broadcast pair**: tick the confirmation, Broadcast pair (or Retry
   missing legs — it skips the already-confirmed TX_C and sends only TX_R).
   Expected: TX_R accepted, state `reveal_broadcast` → `reveal_confirmed` →
   `pq_verified` after refreshes.
7. Re-check Pair detail with refresh + Dogechain cross-check until both
   legs confirm. External target: Dogechain `verified`, commitment matched,
   signature verified.

### Same flow via API (curl)

```bash
BASE=http://127.0.0.1:8080
# log in (capture cookie + csrf from the responses)
curl -c jar -s $BASE/api/auth/login -d '{"wallet":"erwinbantilan","password":"…"}'
# adopt (offline; CSRF header required)
curl -b jar -s $BASE/api/pq/adopt \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"txc_txid":"0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c"}'
# live status incl. carrier check + Dogechain cross-check
curl -b jar -s "$BASE/api/pq/status?txc_txid=0c73…c6c&refresh=true&external=true"
# broadcast missing legs only (explicit approval)
curl -b jar -s $BASE/api/pq/retry \
  -H 'Content-Type: application/json' -H "X-CSRF-Token: $CSRF" \
  -d '{"txc_txid":"0c73…c6c","confirm":true}'
```

### If the carrier is already spent by someone else

The stored TX_R is then permanently unconfirmable (its input is gone).
Options: none that complete THIS commitment — a fresh signature cannot
match the on-chain commitment, so do not pay again expecting to "finish"
it. The funds (change + payment) already moved with TX_C; only the
supplementary proof is lost. Future pairs should broadcast TX_R promptly
after TX_C (the pair flow does this in one approval).

## 3. Testing a NEW Falcon-512 transaction

Testnet first (default config, `mock` backend for dry runs):

1. `./run.sh` (testnet), create wallet, log in.
2. Dashboard → Sync-all (Electrum testnet URL in Settings) or add a UTXO
   manually on Send.
3. Send → falcon512 + full reveal → Generate key → Preview → Build & sign.
   Note `pair_state: ready_to_broadcast`, both txids, and the combined fee.
4. PQ Pairs → pending shows the pair → Pair detail → Broadcast pair
   (mock backend: validates + records, sends nothing; Electrum/testnet:
   actually broadcasts).
5. Pair detail with refresh until `pq_verified`; Dogechain cross-check on
   testnet follows the same `post_quantum` field when indexed.

Mainnet (separately authorized only): dual opt-in
(`mainnet_explicit=true` + `--mainnet`) plus `allow_mainnet_broadcast=true`,
then the same pair flow. External acceptance target: Dogechain `verified`,
Step 1 Confirmed, Step 2 Confirmed, commitment Valid, PQ signature
Verified. Do not claim it until observed.

## 4. Limitations (honest)

- Raccoon-G-44 still needs a native libdogecoin (`--enable-raccoon-g`).
- A 752-byte max Falcon signature spills to a 2-part reveal (verifies, but
  differs from upstream's assumed 1-part shape).
- Third-party backends get single-attempt pair broadcast (their error
  taxonomy is unknown); Core-RPC/Electrum/mock get classified retries.
- Mock-backend state is per-process (dev/dry-run only).
- The explorer cross-check is advisory; local verification is authoritative.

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

## Verification statuses (8)

`unknown`, `commitment-missing`, `commitment-match`, `commitment-mismatch`,
`reveal-partial`, `reveal-complete`, `fully-verified`, `failed`
(codes 0–7, see `verification::VerificationStatus`).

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

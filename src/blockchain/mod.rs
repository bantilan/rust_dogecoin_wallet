//! Chain access: provider trait + Mock (tests/dev), Core RPC (preferred),
//! Electrum (indexed address lookup / broadcast), P2P/SPV stub (FFI-gated),
//! optional third-party REST.
//!
//! Backend preference (per synthesis): Dogecoin Core RPC first (testnet
//! default), libdogecoin P2P/SPV second, third-party API only when explicitly
//! configured. Electrum is the address-index backend: it serves `utxos_for`
//! (which Core RPC cannot) over `ssl://` with a mainnet genesis guard.
//! Broadcast is ALWAYS gated: it needs an explicit [`BroadcastConfirm`], and
//! mainnet additionally needs `allow_mainnet_broadcast` — tests must never
//! enable that.
//!
//! Gaps (see `docs/MODES.md`): Core RPC has no address index, so
//! `utxos_for` over Core RPC is [`ChainError::Unsupported`] (use the
//! Electrum backend, the P2P/SPV scan path once linked, or a third-party
//! API); P2P broadcast/scan needs a native libdogecoin and is a stub here.

pub mod dogechain;
pub mod electrum;
pub mod http;

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::time::Duration;

use crate::config::Network;
use crate::transaction::utxo::Utxo;

#[derive(Debug, Clone)]
pub enum ChainError {
    Transport(String),
    Rpc {
        code: i64,
        message: String,
    },
    /// The backend cannot serve this call (e.g. Core RPC has no address index).
    Unsupported(String),
    /// Broadcast refused by policy (missing confirm / mainnet gate).
    Refused(String),
    Parse(String),
    /// Backend unavailable in this build (P2P without native libdogecoin).
    Unavailable(String),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(m) => write!(f, "chain transport error: {m}"),
            Self::Rpc { code, message } => write!(f, "chain rpc error {code}: {message}"),
            Self::Unsupported(m) => write!(f, "unsupported by this backend: {m}"),
            Self::Refused(m) => write!(f, "broadcast refused: {m}"),
            Self::Parse(m) => write!(f, "chain data parse error: {m}"),
            Self::Unavailable(m) => write!(f, "backend unavailable: {m}"),
        }
    }
}

impl std::error::Error for ChainError {}

/// Explicit broadcast confirmation. There is intentionally no `Default` and
/// no "confirmed" constructor shortcut without naming it: call sites must read
/// `BroadcastConfirm::confirmed()` and mean it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastConfirm {
    confirmed: bool,
}

impl BroadcastConfirm {
    /// The user explicitly confirmed this broadcast (CLI flag, button, …).
    pub fn confirmed() -> Self {
        Self { confirmed: true }
    }

    /// No confirmation (dry runs, tests that must not broadcast).
    pub fn none() -> Self {
        Self { confirmed: false }
    }
}

/// Broadcast policy enforced by EVERY provider's `broadcast`.
#[derive(Debug, Clone)]
pub struct BroadcastPolicy {
    pub network: Network,
    /// When true (default), `BroadcastConfirm::none()` is refused.
    pub require_confirm: bool,
    /// Master kill-switch for mainnet broadcast. Tests keep this false.
    pub allow_mainnet_broadcast: bool,
}

impl BroadcastPolicy {
    pub fn from_config(network: Network, cfg: &crate::config::SecurityConfig) -> Self {
        Self {
            network,
            require_confirm: cfg.require_broadcast_confirm,
            allow_mainnet_broadcast: cfg.allow_mainnet_broadcast,
        }
    }

    pub fn check(&self, confirm: BroadcastConfirm) -> Result<(), ChainError> {
        if self.network == Network::Mainnet && !self.allow_mainnet_broadcast {
            return Err(ChainError::Refused(
                "mainnet broadcast disabled (allow_mainnet_broadcast=false)".to_string(),
            ));
        }
        if self.require_confirm && !confirm.confirmed {
            return Err(ChainError::Refused(
                "broadcast needs explicit confirmation".to_string(),
            ));
        }
        Ok(())
    }
}

/// Chain backend interface. All money stays integer koinu inside [`Utxo`].
pub trait ChainProvider {
    fn backend_name(&self) -> &'static str;
    fn network(&self) -> Network;
    fn chain_height(&self) -> Result<u32, ChainError>;
    fn utxos_for(&self, address: &str) -> Result<Vec<Utxo>, ChainError>;
    /// Raw tx hex by display txid, or `None` when unknown.
    fn raw_tx(&self, txid_hex: &str) -> Result<Option<String>, ChainError>;
    /// Broadcast a raw tx (hex). Returns the display txid. Policy-gated.
    fn broadcast(&self, raw_tx_hex: &str, confirm: BroadcastConfirm) -> Result<String, ChainError>;
    /// On-chain status of a txid. The default (raw-tx presence) cannot see
    /// confirmation heights; indexed backends override with height data.
    fn tx_status(&self, txid_hex: &str) -> Result<TxStatus, ChainError> {
        match self.raw_tx(txid_hex)? {
            Some(_) => Ok(TxStatus::Mempool),
            None => Ok(TxStatus::Unseen),
        }
    }
}

/// On-chain status of one transaction (per-leg tracking).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxStatus {
    /// Backend has never seen this txid.
    Unseen,
    /// Accepted / visible, confirmation height unknown (mempool or unindexed).
    Mempool,
    /// Mined at `block_height` (confirmations = tip - height + 1).
    Mined { block_height: u32 },
}

// ---------------------------------------------------------------------------
// Broadcast error classification + bounded retry (pair sequencing)
// ---------------------------------------------------------------------------

/// What a broadcast failure means for retry policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BroadcastClass {
    /// Already known / in mempool / duplicate: success (idempotent).
    AlreadyKnown,
    /// Parent unknown or inputs not yet visible: retry while the parent lands.
    MissingInputs,
    /// Fee below relay/miner minimum: permanent until rebuilt with more fee.
    InsufficientFee,
    /// Policy refusal or consensus rejection: permanent, do not retry.
    Rejected,
    /// Transport / timeout / unparseable reply: retry with backoff.
    Transport,
}

/// Classify a broadcast error from its backend message. Matching is
/// substring-based over known Core/ElectrumX wordings; unknown rejections
/// fail closed as [`BroadcastClass::Rejected`] (no endless retry of an
/// invalid transaction).
pub fn classify_broadcast_error(e: &ChainError) -> BroadcastClass {
    match e {
        ChainError::Refused(_) | ChainError::Unsupported(_) | ChainError::Unavailable(_) => {
            BroadcastClass::Rejected
        }
        ChainError::Transport(_) => BroadcastClass::Transport,
        ChainError::Parse(m) => {
            // Our own pre-send well-formedness checks are permanent.
            if m.starts_with("broadcast body") {
                BroadcastClass::Rejected
            } else {
                BroadcastClass::Transport
            }
        }
        ChainError::Rpc { message, .. } => {
            let m = message.to_ascii_lowercase();
            if m.contains("already")
                || m.contains("duplicate")
                || m.contains("txn-already")
                || m.contains("tx-already")
                || m.contains("already in mempool")
                || m.contains("already known")
            {
                BroadcastClass::AlreadyKnown
            } else if m.contains("missing inputs")
                || m.contains("missingorspent")
                || m.contains("bad-txns-inputs")
                || m.contains("no such")
                || m.contains("unknown parent")
                || m.contains("orphan")
                || m.contains("mempool conflict")
            {
                BroadcastClass::MissingInputs
            } else if m.contains("fee")
                || m.contains("min relay")
                || m.contains("minrelay")
                || m.contains("insufficient")
                || m.contains("too low")
                || m.contains("dust")
            {
                BroadcastClass::InsufficientFee
            } else {
                BroadcastClass::Rejected
            }
        }
    }
}

/// Bounded retry schedule for one broadcast. Sleeps happen on the caller's
/// (blocking) thread; [`RetryPolicy::test`] disables sleeping for unit tests.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub max_attempts: u32,
    pub base_delay_ms: u64,
    pub max_delay_ms: u64,
}

impl RetryPolicy {
    /// Production default: 5 attempts, 0.5s → 1s → 2s → 4s backoff.
    pub fn default_policy() -> Self {
        Self {
            max_attempts: 5,
            base_delay_ms: 500,
            max_delay_ms: 8000,
        }
    }

    /// Test policy: same attempt budget, no sleeping.
    pub fn test() -> Self {
        Self {
            max_attempts: 5,
            base_delay_ms: 0,
            max_delay_ms: 0,
        }
    }

    fn delay_before(&self, attempt: u32) -> u64 {
        if attempt <= 1 {
            return 0;
        }
        let shift = attempt.saturating_sub(2).min(10);
        self.base_delay_ms
            .saturating_mul(1 << shift)
            .min(self.max_delay_ms)
    }
}

/// Outcome of a retried broadcast: the accepted txid, whether the backend
/// already knew it (idempotent re-broadcast), and attempts spent.
#[derive(Debug, Clone)]
pub struct BroadcastReceipt {
    pub txid: String,
    pub already_known: bool,
    pub attempts: u32,
}

/// Broadcast with classification + bounded exponential backoff.
/// `attempt` performs ONE broadcast round; `expected_txid` is the locally
/// computed txid the backend MUST echo back (a mismatch is a hard error —
/// the backend accepted something else). Returns the first permanent
/// failure; retryable classes exhaust `policy.max_attempts` first.
pub fn broadcast_with_retry(
    mut attempt: impl FnMut() -> Result<String, ChainError>,
    expected_txid: &str,
    policy: &RetryPolicy,
) -> Result<BroadcastReceipt, ChainError> {
    let mut last_err: Option<ChainError> = None;
    for n in 1..=policy.max_attempts.max(1) {
        let delay = policy.delay_before(n);
        if delay > 0 {
            std::thread::sleep(Duration::from_millis(delay));
        }
        match attempt() {
            Ok(txid) => {
                if !txid.eq_ignore_ascii_case(expected_txid) {
                    return Err(ChainError::Parse(
                        "backend accepted a different txid than the local one".to_string(),
                    ));
                }
                return Ok(BroadcastReceipt {
                    txid,
                    already_known: false,
                    attempts: n,
                });
            }
            Err(e) => match classify_broadcast_error(&e) {
                BroadcastClass::AlreadyKnown => {
                    return Ok(BroadcastReceipt {
                        txid: expected_txid.to_string(),
                        already_known: true,
                        attempts: n,
                    })
                }
                BroadcastClass::MissingInputs | BroadcastClass::Transport => {
                    last_err = Some(e);
                }
                BroadcastClass::InsufficientFee | BroadcastClass::Rejected => return Err(e),
            },
        }
    }
    Err(last_err
        .unwrap_or_else(|| ChainError::Transport("broadcast retry budget exhausted".to_string())))
}

// ---------------------------------------------------------------------------
// Mock provider (unit tests, offline dev, dry runs)
// ---------------------------------------------------------------------------

/// In-memory chain for tests and offline flows. Broadcasts are recorded, never sent.
/// Accepted broadcasts enter the mempool set (`raw_tx` serves them); [`MockProvider::mine_tx`]
/// promotes them to mined. [`MockProvider::fail_next_broadcasts`] injects scripted failures
/// for retry-path tests.
#[derive(Debug)]
pub struct MockProvider {
    network: Network,
    height: u32,
    utxos: HashMap<String, Vec<Utxo>>,
    txs: RefCell<HashMap<String, String>>,
    mined: RefCell<HashMap<String, u32>>,
    broadcast_log: RefCell<Vec<String>>,
    failures: RefCell<std::collections::VecDeque<ChainError>>,
    policy: BroadcastPolicy,
}

impl MockProvider {
    pub fn new(network: Network, height: u32) -> Self {
        Self {
            network,
            height,
            utxos: HashMap::new(),
            txs: RefCell::new(HashMap::new()),
            mined: RefCell::new(HashMap::new()),
            broadcast_log: RefCell::new(Vec::new()),
            failures: RefCell::new(std::collections::VecDeque::new()),
            policy: BroadcastPolicy {
                network,
                require_confirm: true,
                allow_mainnet_broadcast: false,
            },
        }
    }

    pub fn with_policy(mut self, policy: BroadcastPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn add_utxo(&mut self, address: &str, utxo: Utxo) {
        self.utxos
            .entry(address.to_string())
            .or_default()
            .push(utxo);
    }

    pub fn add_tx(&mut self, txid_hex: &str, raw_hex: &str) {
        self.txs
            .borrow_mut()
            .insert(txid_hex.to_string(), raw_hex.to_string());
    }

    pub fn set_height(&mut self, height: u32) {
        self.height = height;
    }

    /// Promote a known txid to mined at `block_height` (same-block tests mine
    /// both legs at one height).
    pub fn mine_tx(&mut self, txid_hex: &str, block_height: u32) {
        self.mined
            .borrow_mut()
            .insert(txid_hex.to_string(), block_height);
        if block_height > self.height {
            self.height = block_height;
        }
    }

    /// Script the next `errors.len()` broadcast calls to fail in order (each
    /// failure is still logged as an attempt). Extra broadcasts succeed.
    pub fn fail_next_broadcasts(&self, errors: Vec<ChainError>) {
        self.failures.borrow_mut().extend(errors);
    }

    /// What would have been broadcast (test assertions only).
    pub fn broadcast_log(&self) -> Vec<String> {
        self.broadcast_log.borrow().clone()
    }
}

impl ChainProvider for MockProvider {
    fn backend_name(&self) -> &'static str {
        "mock/in-memory"
    }

    fn network(&self) -> Network {
        self.network
    }

    fn chain_height(&self) -> Result<u32, ChainError> {
        Ok(self.height)
    }

    fn utxos_for(&self, address: &str) -> Result<Vec<Utxo>, ChainError> {
        Ok(self.utxos.get(address).cloned().unwrap_or_default())
    }

    fn raw_tx(&self, txid_hex: &str) -> Result<Option<String>, ChainError> {
        Ok(self.txs.borrow().get(txid_hex).cloned())
    }

    fn broadcast(&self, raw_tx_hex: &str, confirm: BroadcastConfirm) -> Result<String, ChainError> {
        self.policy.check(confirm)?;
        let raw = hex::decode(raw_tx_hex)
            .map_err(|_| ChainError::Parse("broadcast body is not hex".to_string()))?;
        let tx = crate::transaction::parse_legacy(&raw)
            .map_err(|e| ChainError::Parse(format!("broadcast body: {e}")))?;
        let txid = tx.txid_hex();
        self.broadcast_log.borrow_mut().push(raw_tx_hex.to_string());
        if let Some(err) = self.failures.borrow_mut().pop_front() {
            return Err(err);
        }
        // Accepted: visible to raw_tx / tx_status like a mempool entry.
        self.txs
            .borrow_mut()
            .insert(txid.clone(), raw_tx_hex.to_string());
        Ok(txid)
    }

    fn tx_status(&self, txid_hex: &str) -> Result<TxStatus, ChainError> {
        if let Some(h) = self.mined.borrow().get(txid_hex).copied() {
            return Ok(TxStatus::Mined { block_height: h });
        }
        match self.txs.borrow().get(txid_hex) {
            Some(_) => Ok(TxStatus::Mempool),
            None => Ok(TxStatus::Unseen),
        }
    }
}

// ---------------------------------------------------------------------------
// Dogecoin Core JSON-RPC (preferred real backend; testnet default)
// ---------------------------------------------------------------------------

/// Thin Core RPC client: `getblockcount`, `getrawtransaction`, `sendrawtransaction`.
/// No address index exists, so [`ChainProvider::utxos_for`] is unsupported.
/// The RPC password must come from an env var / secret store, never config or logs.
#[derive(Debug, Clone)]
pub struct CoreRpcProvider {
    url: String,
    user: String,
    timeout: Duration,
}

impl CoreRpcProvider {
    /// `url` like `http://127.0.0.1:44555` (testnet RPC default port).
    /// `network` documents the expected chain (Core itself is the authority).
    pub fn new(_network: Network, url: &str, user: &str) -> Result<Self, ChainError> {
        http::parse_url(url).map_err(|e| ChainError::Transport(e.to_string()))?;
        Ok(Self {
            url: url.to_string(),
            user: user.to_string(),
            timeout: Duration::from_secs(15),
        })
    }

    pub fn testnet_default(user: &str) -> Result<Self, ChainError> {
        Self::new(Network::Testnet, "http://127.0.0.1:44555", user)
    }

    /// Build the JSON-RPC request body (pure; unit-tested, no I/O).
    pub fn request_body(method: &str, params: &serde_json::Value) -> String {
        serde_json::json!({
            "jsonrpc": "1.0",
            "id": "rust-dogecoin-wallet",
            "method": method,
            "params": params,
        })
        .to_string()
    }

    /// Parse a JSON-RPC response body into `result` (pure; unit-tested).
    pub fn parse_result(body: &[u8]) -> Result<serde_json::Value, ChainError> {
        let v: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| ChainError::Parse(format!("rpc json: {e}")))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return Err(ChainError::Rpc {
                code: err.get("code").and_then(|c| c.as_i64()).unwrap_or(-1),
                message: err
                    .get("message")
                    .and_then(|m| m.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
            });
        }
        v.get("result")
            .cloned()
            .ok_or_else(|| ChainError::Parse("rpc response has no result".to_string()))
    }

    fn call(
        &self,
        rpc_password: &str,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value, ChainError> {
        let body = Self::request_body(method, params);
        let (code, resp) = http::post_json(
            &self.url,
            Some((&self.user, rpc_password)),
            &body,
            self.timeout,
        )
        .map_err(|e| ChainError::Transport(e.to_string()))?;
        if code == 401 || code == 403 {
            return Err(ChainError::Transport(format!(
                "rpc auth failed (http {code})"
            )));
        }
        if code != 200 {
            return Err(ChainError::Transport(format!("rpc http status {code}")));
        }
        Self::parse_result(&resp)
    }

    /// Live height query (needs the RPC password; performs network I/O).
    pub fn live_height(&self, rpc_password: &str) -> Result<u32, ChainError> {
        let v = self.call(rpc_password, "getblockcount", &serde_json::json!([]))?;
        v.as_u64()
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| ChainError::Parse("getblockcount is not a u32".to_string()))
    }

    /// Live raw-tx fetch (network I/O). `None` when Core reports "no such tx".
    pub fn live_raw_tx(
        &self,
        rpc_password: &str,
        txid_hex: &str,
    ) -> Result<Option<String>, ChainError> {
        match self.call(
            rpc_password,
            "getrawtransaction",
            &serde_json::json!([txid_hex]),
        ) {
            Ok(v) => v
                .as_str()
                .map(|s| Some(s.to_string()))
                .ok_or_else(|| ChainError::Parse("getrawtransaction is not a string".to_string())),
            Err(ChainError::Rpc { code: -5, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Live broadcast (network I/O). Policy-gated like every provider.
    pub fn live_broadcast(
        &self,
        rpc_password: &str,
        policy: &BroadcastPolicy,
        raw_tx_hex: &str,
        confirm: BroadcastConfirm,
    ) -> Result<String, ChainError> {
        policy.check(confirm)?;
        let v = self.call(
            rpc_password,
            "sendrawtransaction",
            &serde_json::json!([raw_tx_hex]),
        )?;
        v.as_str()
            .map(|s| s.to_string())
            .ok_or_else(|| ChainError::Parse("sendrawtransaction is not a txid".to_string()))
    }

    /// Live UTXO lookup (network I/O): `Some(script_pubkey_hex)` while the
    /// outpoint is unspent, `None` when spent or unknown to Core. The coin
    /// value is deliberately NOT parsed (Core reports decimal floats; this
    /// wallet keeps integer koinu from its own transaction bytes).
    pub fn live_gettxout(
        &self,
        rpc_password: &str,
        txid_hex: &str,
        vout: u32,
    ) -> Result<Option<String>, ChainError> {
        let v = self.call(
            rpc_password,
            "gettxout",
            &serde_json::json!([txid_hex, vout, false]),
        )?;
        if v.is_null() {
            return Ok(None);
        }
        v.get("scriptPubKey")
            .and_then(|s| s.get("hex"))
            .and_then(|h| h.as_str())
            .map(|s| Some(s.to_string()))
            .ok_or_else(|| ChainError::Parse("gettxout.scriptPubKey.hex missing".to_string()))
    }

    /// Live per-tx status (network I/O): verbose `getrawtransaction` gives
    /// confirmations + blockhash, `getblock` resolves the height. `None` when
    /// Core reports no such transaction (unseen).
    pub fn live_tx_status(
        &self,
        rpc_password: &str,
        txid_hex: &str,
    ) -> Result<TxStatus, ChainError> {
        let v = match self.call(
            rpc_password,
            "getrawtransaction",
            &serde_json::json!([txid_hex, true]),
        ) {
            Ok(v) => v,
            Err(ChainError::Rpc { code: -5, .. }) => return Ok(TxStatus::Unseen),
            Err(e) => return Err(e),
        };
        let confirmations = v.get("confirmations").and_then(|c| c.as_u64()).unwrap_or(0);
        if confirmations == 0 {
            return Ok(TxStatus::Mempool);
        }
        let Some(blockhash) = v.get("blockhash").and_then(|b| b.as_str()) else {
            return Ok(TxStatus::Mempool);
        };
        let block = self.call(rpc_password, "getblock", &serde_json::json!([blockhash]))?;
        let height = block
            .get("height")
            .and_then(|h| h.as_u64())
            .and_then(|h| u32::try_from(h).ok())
            .ok_or_else(|| ChainError::Parse("getblock.height is not a u32".to_string()))?;
        Ok(TxStatus::Mined {
            block_height: height,
        })
    }
}

// ---------------------------------------------------------------------------
// P2P / SPV stub (needs native libdogecoin; future work)
// ---------------------------------------------------------------------------

/// libdogecoin P2P/SPV backend placeholder. Reports availability honestly and
/// refuses every call until the FFI scan/broadcast path lands (it cannot be
/// exercised without a native libdogecoin build, so a fake would be worse).
#[derive(Debug, Clone)]
pub struct P2pProvider {
    network: Network,
}

impl P2pProvider {
    pub fn new(network: Network) -> Self {
        Self { network }
    }

    /// True only in binaries linked against native libdogecoin.
    pub fn available() -> bool {
        cfg!(libdogecoin_linked)
    }
}

impl ChainProvider for P2pProvider {
    fn backend_name(&self) -> &'static str {
        "libdogecoin-p2p/stub"
    }

    fn network(&self) -> Network {
        self.network
    }

    fn chain_height(&self) -> Result<u32, ChainError> {
        Err(ChainError::Unavailable(
            "p2p/spv scan needs a native libdogecoin build (run ./install.sh, then rebuild)"
                .to_string(),
        ))
    }

    fn utxos_for(&self, _address: &str) -> Result<Vec<Utxo>, ChainError> {
        Err(ChainError::Unavailable(
            "p2p/spv scan needs a native libdogecoin build".to_string(),
        ))
    }

    fn raw_tx(&self, _txid_hex: &str) -> Result<Option<String>, ChainError> {
        Err(ChainError::Unavailable(
            "p2p tx fetch needs a native libdogecoin build".to_string(),
        ))
    }

    fn broadcast(
        &self,
        _raw_tx_hex: &str,
        _confirm: BroadcastConfirm,
    ) -> Result<String, ChainError> {
        Err(ChainError::Unavailable(
            "p2p broadcast needs a native libdogecoin build".to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// Optional third-party REST API (explicit opt-in only)
// ---------------------------------------------------------------------------

/// Minimal third-party REST client. Endpoints are `GET {base}/height`,
/// `GET {base}/utxos/{address}`, `GET {base}/tx/{txid}`, `POST {base}/broadcast`.
/// Response shapes are parsed defensively as `serde_json::Value`.
#[derive(Debug, Clone)]
pub struct ThirdPartyProvider {
    base_url: String,
}

impl ThirdPartyProvider {
    /// `network` documents the expected chain; callers pass their own
    /// timeouts per call.
    pub fn new(_network: Network, base_url: &str) -> Result<Self, ChainError> {
        http::parse_url(base_url).map_err(|e| ChainError::Transport(e.to_string()))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
        })
    }

    pub fn height_url(&self) -> String {
        format!("{}/height", self.base_url)
    }

    pub fn utxos_url(&self, address: &str) -> String {
        format!("{}/utxos/{address}", self.base_url)
    }

    pub fn tx_url(&self, txid_hex: &str) -> String {
        format!("{}/tx/{txid_hex}", self.base_url)
    }

    pub fn broadcast_url(&self) -> String {
        format!("{}/broadcast", self.base_url)
    }

    /// Parse a utxo-list body: `[{"txid","vout","spk","value_koinu"}]`.
    pub fn parse_utxos(body: &[u8]) -> Result<Vec<Utxo>, ChainError> {
        let v: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| ChainError::Parse(format!("utxos json: {e}")))?;
        let arr = v
            .as_array()
            .ok_or_else(|| ChainError::Parse("utxos body is not an array".to_string()))?;
        let mut out = Vec::with_capacity(arr.len());
        for (i, e) in arr.iter().enumerate() {
            let err = |what: &str| ChainError::Parse(format!("utxo[{i}].{what} invalid"));
            let txid_hex = e
                .get("txid")
                .and_then(|x| x.as_str())
                .ok_or_else(|| err("txid"))?;
            let spk_hex = e
                .get("spk")
                .and_then(|x| x.as_str())
                .ok_or_else(|| err("spk"))?;
            out.push(Utxo {
                txid_serial: crate::transaction::txid_hex_to_serial(txid_hex)
                    .map_err(|_| err("txid"))?,
                vout: e
                    .get("vout")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| err("vout"))? as u32,
                script_pubkey: hex::decode(spk_hex).map_err(|_| err("spk"))?,
                value_koinu: e
                    .get("value_koinu")
                    .and_then(|x| x.as_i64())
                    .ok_or_else(|| err("value_koinu"))?,
            });
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_utxo() -> Utxo {
        Utxo {
            txid_serial: [0x01; 32],
            vout: 0,
            script_pubkey: vec![0x76, 0xa9],
            value_koinu: 100_000_000,
        }
    }

    #[test]
    fn mock_provider_serves_offline_data() {
        let mut m = MockProvider::new(Network::Testnet, 500);
        m.add_utxo("naddr", sample_utxo());
        m.add_tx(&"aa".repeat(32), "deadbeef");
        assert_eq!(m.chain_height().unwrap(), 500);
        assert_eq!(m.utxos_for("naddr").unwrap().len(), 1);
        assert!(m.utxos_for("other").unwrap().is_empty());
        assert_eq!(
            m.raw_tx(&"aa".repeat(32)).unwrap(),
            Some("deadbeef".to_string())
        );
        assert_eq!(m.raw_tx(&"bb".repeat(32)).unwrap(), None);
    }

    #[test]
    fn broadcast_needs_confirm_and_parses_txid() {
        let m = MockProvider::new(Network::Testnet, 1);
        let tx = crate::transaction::TxTemplate::new(
            vec![crate::transaction::TxIn::unsigned([0; 32], 0)],
            vec![],
        );
        let hex_tx = hex::encode(tx.serialize());
        // No confirm -> refused, and nothing logged.
        assert!(matches!(
            m.broadcast(&hex_tx, BroadcastConfirm::none()),
            Err(ChainError::Refused(_))
        ));
        assert!(m.broadcast_log().is_empty());
        // Confirmed -> returns the real txid.
        let txid = m.broadcast(&hex_tx, BroadcastConfirm::confirmed()).unwrap();
        assert_eq!(txid, tx.txid_hex());
        assert_eq!(m.broadcast_log(), vec![hex_tx]);
        // Garbage hex refused even when confirmed.
        assert!(m.broadcast("zzzz", BroadcastConfirm::confirmed()).is_err());
    }

    #[test]
    fn mainnet_broadcast_never_without_kill_switch() {
        let m = MockProvider::new(Network::Mainnet, 1);
        let tx = crate::transaction::TxTemplate::new(vec![], vec![]);
        let hex_tx = hex::encode(tx.serialize());
        // Even WITH explicit confirmation, the default mainnet policy refuses.
        assert!(matches!(
            m.broadcast(&hex_tx, BroadcastConfirm::confirmed()),
            Err(ChainError::Refused(_))
        ));
        assert!(m.broadcast_log().is_empty());
    }

    #[test]
    fn core_rpc_body_and_result_parsing() {
        let body = CoreRpcProvider::request_body("getblockcount", &serde_json::json!([]));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["method"], "getblockcount");
        let ok = br#"{"result":12345,"error":null,"id":"x"}"#;
        assert_eq!(
            CoreRpcProvider::parse_result(ok).unwrap(),
            serde_json::json!(12345)
        );
        let err = br#"{"result":null,"error":{"code":-5,"message":"No such mempool transaction"},"id":"x"}"#;
        assert!(matches!(
            CoreRpcProvider::parse_result(err),
            Err(ChainError::Rpc { code: -5, .. })
        ));
        assert!(CoreRpcProvider::parse_result(b"not json").is_err());
        // https endpoints (public Core-RPC gateways) are accepted.
        assert!(CoreRpcProvider::new(Network::Testnet, "https://x/", "u").is_ok());
    }

    /// Live read-only check against a public testnet gateway (manual only:
    /// `cargo test -- --ignored`). Excluded from the default suite so tests
    /// stay offline. Sends only `getblockcount`; no wallet data, no broadcast.
    #[test]
    #[ignore]
    fn live_https_getblockcount_via_public_testnet() {
        let p = CoreRpcProvider::new(Network::Testnet, "https://dogecoin-testnet.drpc.org", "")
            .unwrap();
        let height = p.live_height("").unwrap();
        assert!(height > 1_000_000, "unexpected height {height}");
    }

    #[test]
    fn third_party_urls_and_utxo_parsing() {
        let p = ThirdPartyProvider::new(Network::Testnet, "http://api:8080/v1/").unwrap();
        assert_eq!(p.height_url(), "http://api:8080/v1/height");
        assert_eq!(p.utxos_url("nA"), "http://api:8080/v1/utxos/nA");
        let body = format!(
            r#"[{{"txid":"{}","vout":2,"spk":"76a9","value_koinu":500}}]"#,
            "ab".repeat(32)
        );
        let utxos = ThirdPartyProvider::parse_utxos(body.as_bytes()).unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!((utxos[0].vout, utxos[0].value_koinu), (2, 500));
        assert!(ThirdPartyProvider::parse_utxos(b"{}").is_err());
    }

    #[test]
    fn broadcast_classification_covers_known_wordings() {
        use BroadcastClass::*;
        let rpc = |m: &str| ChainError::Rpc {
            code: -26,
            message: m.to_string(),
        };
        assert_eq!(
            classify_broadcast_error(&rpc("txn-already-in-mempool")),
            AlreadyKnown
        );
        assert_eq!(
            classify_broadcast_error(&rpc("Transaction already in block chain")),
            AlreadyKnown
        );
        assert_eq!(
            classify_broadcast_error(&rpc("bad-txns-inputs-missingorspent")),
            MissingInputs
        );
        assert_eq!(
            classify_broadcast_error(&rpc("Missing inputs")),
            MissingInputs
        );
        assert_eq!(
            classify_broadcast_error(&rpc("No such mempool or blockchain transaction.")),
            MissingInputs
        );
        assert_eq!(
            classify_broadcast_error(&rpc("min relay fee not met")),
            InsufficientFee
        );
        assert_eq!(
            classify_broadcast_error(&rpc("insufficient fee, rejecting replacement")),
            InsufficientFee
        );
        // Unknown consensus rejections fail fast (no endless retry).
        assert_eq!(
            classify_broadcast_error(&rpc("bad-txns-vout-negative")),
            Rejected
        );
        assert_eq!(
            classify_broadcast_error(&ChainError::Transport("timeout".to_string())),
            Transport
        );
        assert_eq!(
            classify_broadcast_error(&ChainError::Parse("broadcast body: bad".to_string())),
            Rejected
        );
        assert_eq!(
            classify_broadcast_error(&ChainError::Refused("policy".to_string())),
            Rejected
        );
    }

    #[test]
    fn retry_succeeds_after_transient_failures_and_validates_txid() {
        let policy = RetryPolicy::test();
        // 2 transient failures, then success echoing the expected txid.
        let mut calls = 0;
        let receipt = broadcast_with_retry(
            || {
                calls += 1;
                if calls < 3 {
                    Err(ChainError::Transport("timeout".to_string()))
                } else {
                    Ok("ab".repeat(32))
                }
            },
            &"ab".repeat(32),
            &policy,
        )
        .unwrap();
        assert_eq!((receipt.attempts, receipt.already_known), (3, false));
        // Already-known is success (idempotent re-broadcast).
        let receipt = broadcast_with_retry(
            || {
                Err(ChainError::Rpc {
                    code: -27,
                    message: "Transaction already in block chain".to_string(),
                })
            },
            &"ab".repeat(32),
            &policy,
        )
        .unwrap();
        assert!(receipt.already_known);
        // A backend echoing a DIFFERENT txid is a hard error, not success.
        assert!(broadcast_with_retry(|| Ok("cc".repeat(32)), &"ab".repeat(32), &policy).is_err());
        // Permanent rejections fail fast (single attempt).
        let mut calls = 0;
        let err = broadcast_with_retry(
            || {
                calls += 1;
                Err(ChainError::Rpc {
                    code: -26,
                    message: "bad-txns-vout-negative".to_string(),
                })
            },
            &"ab".repeat(32),
            &policy,
        )
        .unwrap_err();
        assert_eq!(calls, 1);
        assert!(matches!(err, ChainError::Rpc { .. }));
        // Retryable failures exhaust the budget, then surface the last error.
        let mut calls = 0;
        let err = broadcast_with_retry(
            || {
                calls += 1;
                Err(ChainError::Transport("down".to_string()))
            },
            &"ab".repeat(32),
            &policy,
        )
        .unwrap_err();
        assert_eq!(calls, 5);
        assert!(matches!(err, ChainError::Transport(_)));
    }

    #[test]
    fn mock_mempool_mined_lifecycle_and_failure_injection() {
        let mut m = MockProvider::new(Network::Testnet, 100);
        let tx = crate::transaction::TxTemplate::new(
            vec![crate::transaction::TxIn::unsigned([0x22; 32], 0)],
            vec![],
        );
        let hex_tx = hex::encode(tx.serialize());
        let txid = tx.txid_hex();
        assert_eq!(m.tx_status(&txid).unwrap(), TxStatus::Unseen);
        m.fail_next_broadcasts(vec![ChainError::Transport("flaky".to_string())]);
        assert!(m.broadcast(&hex_tx, BroadcastConfirm::confirmed()).is_err());
        assert_eq!(m.tx_status(&txid).unwrap(), TxStatus::Unseen);
        m.broadcast(&hex_tx, BroadcastConfirm::confirmed()).unwrap();
        assert_eq!(m.tx_status(&txid).unwrap(), TxStatus::Mempool);
        m.mine_tx(&txid, 101);
        assert_eq!(
            m.tx_status(&txid).unwrap(),
            TxStatus::Mined { block_height: 101 }
        );
        // Policy gates still hold (tested elsewhere); log shows both attempts.
        assert_eq!(m.broadcast_log().len(), 2);
    }

    #[test]
    fn p2p_stub_reports_unavailable() {
        let p = P2pProvider::new(Network::Testnet);
        assert!(matches!(p.chain_height(), Err(ChainError::Unavailable(_))));
        // In this (stub FFI) build the linked cfg is off; if a native build
        // ever runs this test, availability flips but calls still refuse until
        // the FFI path is implemented — either way no silent fake.
        let _ = P2pProvider::available();
    }
}

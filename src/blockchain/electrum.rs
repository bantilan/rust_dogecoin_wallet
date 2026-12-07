//! Electrum-protocol client (ElectrumX protocol 1.4): indexed address
//! balances, UTXO lists, transaction fetch, broadcast, and chain height.
//!
//! Transport is one short-lived connection per call over `ssl://host:port`
//! (TLS with verified certificates — the same rustls/Mozilla roots as the
//! HTTPS client) or `tcp://host:port` for **loopback only**. Plaintext to a
//! remote host would leak every queried address and accept tampered answers,
//! so remote `tcp://` is refused outright, not warned about.
//!
//! Wire format: one JSON-RPC request object per line (`\n`-terminated),
//! one JSON response line back; batch calls send a JSON array and match
//! replies by `id` (order is not guaranteed).
//!
//! Address queries use the Electrum scripthash scheme:
//! `scripthash = hex(reverse(sha256(scriptPubKey)))`. Only P2PKH addresses
//! for the active network are accepted (matching what this wallet can sign);
//! anything else is refused explicitly.
//!
//! Wrong-network guard: on mainnet, every call is batched with
//! `server.features` and the returned `genesis_hash` must equal
//! [`MAINNET_GENESIS`] (pinned from Blockchair, rosetta-dogecoin, DogeJS and
//! other chainparam sources; observed live on
//! `dogecoin.stackwallet.com:50022`). A mismatch refuses the whole call, so a
//! misconfigured server can never feed mainnet answers from another chain.
//! Testnet/regtest have no pinned public server, so the operator must point
//! at the matching network — the same operator-responsibility rule as
//! `core-rpc` (which performs no network check at all).

use std::io::{BufRead, BufReader, Read, Write};
use std::time::Duration;

use sha2::{Digest, Sha256};

use super::http;
use super::{BroadcastConfirm, BroadcastPolicy, ChainError, ChainProvider};
use crate::config::Network;
use crate::transaction::utxo::Utxo;
use crate::wallet;

/// Dogecoin mainnet genesis block hash (display order). Cross-checked against
/// Blockchair block 0, rosetta-dogecoin, decred dcrdex, DogeJS and dv-net
/// chainparams, plus a live `server.features` query.
pub const MAINNET_GENESIS: &str =
    "1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691";

/// Cap on one Electrum response line (bounds memory on hostile input).
const MAX_LINE: usize = 64 * 1024 * 1024;

const CLIENT_NAME: &str = "rust-dogecoin-wallet/0.1";
const PROTOCOL_WANT: &str = "1.4";

// ---------------------------------------------------------------------------
// Endpoint parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElectrumEndpoint {
    pub host: String,
    pub port: u16,
    pub tls: bool,
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "::1"
}

/// Parse `ssl://host:port` or `tcp://host:port`. The port is required (there
/// is no universal Electrum default across coins). Remote `tcp://` is refused:
/// use `ssl://` or run the server on loopback.
pub fn parse_endpoint(s: &str) -> Result<ElectrumEndpoint, ChainError> {
    let err = |m: &str| ChainError::Parse(format!("bad electrum endpoint '{s}': {m}"));
    let (rest, tls) = s
        .strip_prefix("ssl://")
        .map(|r| (r, true))
        .or_else(|| s.strip_prefix("tcp://").map(|r| (r, false)))
        .ok_or_else(|| err("must start with ssl:// or tcp://"))?;
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port) = authority
        .rsplit_once(':')
        .ok_or_else(|| err("missing :port (no default; e.g. ssl://host:50022)"))?;
    // Allow bracketed IPv6 literals: [::1]:50001.
    let (host, bracketed) = match (host.strip_prefix('['), host.strip_suffix(']')) {
        (None, None) => (host, false),
        _ => (
            host.strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .ok_or_else(|| err("bad bracketed IPv6 literal"))?,
            true,
        ),
    };
    if host.is_empty() {
        return Err(err("empty host"));
    }
    if !bracketed && host.contains(':') {
        return Err(err(
            "bare IPv6 literals need brackets, e.g. ssl://[::1]:50022",
        ));
    }
    let port: u16 = port.parse().map_err(|_| err("bad :port"))?;
    if !tls && !is_loopback_host(host) {
        return Err(ChainError::Parse(format!(
            "refusing plaintext tcp:// to non-loopback host '{host}': queried addresses \
             would leak and answers could be tampered with; use ssl:// instead"
        )));
    }
    Ok(ElectrumEndpoint {
        host: host.to_string(),
        port,
        tls,
    })
}

// ---------------------------------------------------------------------------
// Scripthash + address helpers (pure; unit-tested)
// ---------------------------------------------------------------------------

/// Electrum scripthash: `hex(reverse(sha256(scriptPubKey)))`.
pub fn scripthash_hex(script: &[u8]) -> String {
    let digest = Sha256::digest(script);
    let mut rev = digest.to_vec();
    rev.reverse();
    hex::encode(rev)
}

/// Decode a P2PKH address for `network` into `(scriptPubKey, scripthash_hex)`.
/// Refuses bad checksums and non-P2PKH / foreign-network versions explicitly.
pub fn address_spk_and_scripthash(
    address: &str,
    network: Network,
) -> Result<(Vec<u8>, String), ChainError> {
    let (version, hash) = wallet::decode_address(address)
        .map_err(|e| ChainError::Parse(format!("bad address: {e}")))?;
    if version != network.p2pkh_prefix() {
        return Err(ChainError::Parse(
            "address is not a P2PKH address for this network".to_string(),
        ));
    }
    let spk = wallet::p2pkh_script(&hash);
    let scripthash = scripthash_hex(&spk);
    Ok((spk, scripthash))
}

// ---------------------------------------------------------------------------
// Request / response codec (pure; unit-tested)
// ---------------------------------------------------------------------------

/// Build one `\n`-terminated request line (single object, or a JSON array
/// when `calls` holds more than one entry). Methods/params are internal
/// constants and caller-supplied hex — always serialized via serde_json.
pub fn request_line(calls: &[(u64, &str, serde_json::Value)]) -> String {
    let mk = |(id, method, params): &(u64, &str, serde_json::Value)| serde_json::json!({"id": id, "method": method, "params": params});
    let body = if calls.len() == 1 {
        mk(&calls[0]).to_string()
    } else {
        serde_json::Value::Array(calls.iter().map(mk).collect()).to_string()
    };
    format!("{body}\n")
}

/// Extract the `result` of the response object whose `id` matches
/// `expect_id`. Electrum errors become [`ChainError::Rpc`].
pub fn parse_response(line: &[u8], expect_id: u64) -> Result<serde_json::Value, ChainError> {
    let v: serde_json::Value = serde_json::from_slice(line)
        .map_err(|e| ChainError::Parse(format!("electrum json: {e}")))?;
    let obj = match &v {
        serde_json::Value::Array(arr) => arr
            .iter()
            .find(|o| o.get("id").and_then(|i| i.as_u64()) == Some(expect_id))
            .ok_or_else(|| {
                ChainError::Parse(format!("electrum batch has no reply for id {expect_id}"))
            })?,
        o => {
            if o.get("id").and_then(|i| i.as_u64()) != Some(expect_id) {
                return Err(ChainError::Parse("electrum reply id mismatch".to_string()));
            }
            o
        }
    };
    if let Some(err) = obj.get("error").filter(|e| !e.is_null()) {
        return Err(ChainError::Rpc {
            code: err.get("code").and_then(|c| c.as_i64()).unwrap_or(-1),
            message: err
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("unknown")
                .to_string(),
        });
    }
    obj.get("result")
        .cloned()
        .ok_or_else(|| ChainError::Parse("electrum reply has no result".to_string()))
}

/// Parse `blockchain.scripthash.get_balance` →
/// `(confirmed_koinu, unconfirmed_koinu)`. Unconfirmed may be negative
/// (spending unconfirmed inputs), so it parses as `i64`.
pub fn parse_balance(v: &serde_json::Value) -> Result<(i64, i64), ChainError> {
    let confirmed = v
        .get("confirmed")
        .and_then(|c| c.as_u64())
        .and_then(|c| i64::try_from(c).ok())
        .ok_or_else(|| ChainError::Parse("balance.confirmed is not a u64 koinu".to_string()))?;
    let unconfirmed = match v.get("unconfirmed") {
        None => 0,
        Some(u) => u
            .as_i64()
            .ok_or_else(|| ChainError::Parse("balance.unconfirmed is not i64".to_string()))?,
    };
    Ok((confirmed, unconfirmed))
}

/// Address snapshot: `(balance, script_pubkey, unspent entries, height)`.
pub type AddressSnapshot = ((i64, i64), Vec<u8>, Vec<ElectrumUnspent>, u32);

/// One `blockchain.scripthash.listunspent` entry, still address-agnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElectrumUnspent {
    pub tx_hash: String,
    pub tx_pos: u32,
    pub value_koinu: i64,
    pub height: u32,
}

/// Parse one listunspent entry. `tx_hash` must be 64 hex (display order);
/// `height` 0 means mempool (unconfirmed).
pub fn parse_unspent(e: &serde_json::Value) -> Result<ElectrumUnspent, ChainError> {
    let tx_hash = e
        .get("tx_hash")
        .and_then(|x| x.as_str())
        .ok_or_else(|| ChainError::Parse("unspent.tx_hash missing".to_string()))?;
    if tx_hash.len() != 64 || hex::decode(tx_hash).is_err() {
        return Err(ChainError::Parse(
            "unspent.tx_hash is not 64 hex".to_string(),
        ));
    }
    let tx_pos = e
        .get("tx_pos")
        .and_then(|x| x.as_u64())
        .and_then(|x| u32::try_from(x).ok())
        .ok_or_else(|| ChainError::Parse("unspent.tx_pos is not a u32".to_string()))?;
    let value_koinu = e
        .get("value")
        .and_then(|x| x.as_u64())
        .and_then(|x| i64::try_from(x).ok())
        .ok_or_else(|| ChainError::Parse("unspent.value is not u64 koinu".to_string()))?;
    let height = e
        .get("height")
        .and_then(|x| x.as_u64())
        .and_then(|x| u32::try_from(x).ok())
        .ok_or_else(|| ChainError::Parse("unspent.height is not a u32".to_string()))?;
    Ok(ElectrumUnspent {
        tx_hash: tx_hash.to_string(),
        tx_pos,
        value_koinu,
        height,
    })
}

/// One `blockchain.scripthash.get_history` entry. `height` ≤ 0 means
/// unconfirmed (0 = mempool with unconfirmed parents, -1 = mempool).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxHistoryEntry {
    pub tx_hash: String,
    pub height: i64,
}

/// Parse one history entry. `tx_hash` must be 64 hex (display order).
pub fn parse_history_entry(e: &serde_json::Value) -> Result<TxHistoryEntry, ChainError> {
    let tx_hash = e
        .get("tx_hash")
        .and_then(|x| x.as_str())
        .ok_or_else(|| ChainError::Parse("history.tx_hash missing".to_string()))?;
    if tx_hash.len() != 64 || hex::decode(tx_hash).is_err() {
        return Err(ChainError::Parse(
            "history.tx_hash is not 64 hex".to_string(),
        ));
    }
    let height = e
        .get("height")
        .and_then(|x| x.as_i64())
        .ok_or_else(|| ChainError::Parse("history.height is not an integer".to_string()))?;
    Ok(TxHistoryEntry {
        tx_hash: tx_hash.to_string(),
        height,
    })
}

/// Parse `blockchain.headers.subscribe` → chain height.
pub fn parse_height(v: &serde_json::Value) -> Result<u32, ChainError> {
    v.get("height")
        .and_then(|h| h.as_u64())
        .and_then(|h| u32::try_from(h).ok())
        .ok_or_else(|| ChainError::Parse("headers.subscribe.height is not a u32".to_string()))
}

/// Parse `server.features` → `(server_version, genesis_hash)`.
pub fn parse_features(v: &serde_json::Value) -> Result<(String, String), ChainError> {
    let version = v
        .get("server_version")
        .and_then(|x| x.as_str())
        .ok_or_else(|| ChainError::Parse("server.features has no server_version".to_string()))?;
    let genesis = v
        .get("genesis_hash")
        .and_then(|x| x.as_str())
        .ok_or_else(|| ChainError::Parse("server.features has no genesis_hash".to_string()))?;
    Ok((version.to_string(), genesis.to_string()))
}

/// Enforce the wrong-network guard: on mainnet the server's genesis must
/// match [`MAINNET_GENESIS`]. Other networks have no pinned server, so the
/// operator's endpoint choice stands (documented, same as `core-rpc`).
pub fn check_genesis(network: Network, genesis_hash: &str) -> Result<(), ChainError> {
    if network == Network::Mainnet && genesis_hash != MAINNET_GENESIS {
        return Err(ChainError::Parse(format!(
            "electrum server genesis {genesis_hash} is not Dogecoin mainnet; refusing \
             (point electrum_url at a mainnet server)"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Transport: one short-lived connection per call
// ---------------------------------------------------------------------------

/// Read one `\n`-terminated line, capped at [`MAX_LINE`] bytes.
fn read_line_capped<R: BufRead>(r: &mut R) -> Result<Vec<u8>, ChainError> {
    let mut buf = Vec::new();
    r.by_ref()
        .take((MAX_LINE + 1) as u64)
        .read_until(b'\n', &mut buf)
        .map_err(|e| ChainError::Transport(format!("electrum read: {e}")))?;
    if buf.is_empty() {
        return Err(ChainError::Parse(
            "electrum server closed the connection".to_string(),
        ));
    }
    if buf.len() > MAX_LINE {
        return Err(ChainError::Parse(
            "electrum response exceeds 64 MiB".to_string(),
        ));
    }
    Ok(buf)
}

/// Open a connection, send one request line, return one response line.
fn transact(
    endpoint: &ElectrumEndpoint,
    request_line: &str,
    timeout: Duration,
) -> Result<Vec<u8>, ChainError> {
    let mut stream = http::connect_host(&endpoint.host, endpoint.port, timeout)
        .map_err(|e| ChainError::Transport(e.to_string()))?;
    if !endpoint.tls {
        stream
            .write_all(request_line.as_bytes())
            .map_err(|e| ChainError::Transport(format!("electrum write: {e}")))?;
        let mut reader = BufReader::new(&mut stream);
        return read_line_capped(&mut reader);
    }
    let server_name = endpoint
        .host
        .clone()
        .try_into()
        .map_err(|_| ChainError::Parse(format!("bad TLS server name: {}", endpoint.host)))?;
    let mut conn = rustls::ClientConnection::new(http::tls_client_config(), server_name)
        .map_err(|e| ChainError::Transport(format!("tls setup: {e}")))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut stream);
    tls.write_all(request_line.as_bytes())
        .map_err(|e| ChainError::Transport(format!("electrum write: {e}")))?;
    let mut reader = BufReader::new(&mut tls);
    let out = read_line_capped(&mut reader);
    conn.send_close_notify();
    out
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Blocking Electrum client. Every fallible value from the server is
/// validated (ids, hex shapes, integer ranges) — chain data is untrusted.
#[derive(Debug, Clone)]
pub struct ElectrumClient {
    network: Network,
    endpoint: ElectrumEndpoint,
    timeout: Duration,
}

impl ElectrumClient {
    pub fn new(network: Network, endpoint: &str) -> Result<Self, ChainError> {
        Ok(Self {
            network,
            endpoint: parse_endpoint(endpoint)?,
            timeout: Duration::from_secs(15),
        })
    }

    pub fn endpoint(&self) -> &ElectrumEndpoint {
        &self.endpoint
    }

    /// Raw batch call: one connection, replies matched by id.
    fn batch(
        &self,
        calls: &[(&str, serde_json::Value)],
    ) -> Result<Vec<serde_json::Value>, ChainError> {
        let numbered: Vec<(u64, &str, serde_json::Value)> = calls
            .iter()
            .enumerate()
            .map(|(i, (m, p))| (i as u64, *m, p.clone()))
            .collect();
        let line = transact(&self.endpoint, &request_line(&numbered), self.timeout)?;
        numbered
            .iter()
            .map(|(id, _, _)| parse_response(&line, *id))
            .collect()
    }

    /// Single call, with the mainnet genesis guard (batched `server.features`).
    fn call(
        &self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, ChainError> {
        if self.network == Network::Mainnet {
            let out =
                self.batch(&[("server.features", serde_json::json!([])), (method, params)])?;
            let (_, genesis) = parse_features(&out[0])?;
            check_genesis(self.network, &genesis)?;
            return Ok(out[1].clone());
        }
        Ok(self.batch(&[(method, params)])?.remove(0))
    }

    /// Unguarded `server.features` (used by the guard itself, tests, `/api/status`).
    pub fn live_features(&self) -> Result<(String, String), ChainError> {
        let out = self.batch(&[("server.features", serde_json::json!([]))])?;
        parse_features(&out[0])
    }

    /// One-connection snapshot for an address: `(balance, spk, unspent, height)`.
    /// Preferred over separate calls (one TLS handshake instead of three).
    pub fn live_snapshot(&self, address: &str) -> Result<AddressSnapshot, ChainError> {
        let (spk, scripthash) = address_spk_and_scripthash(address, self.network)?;
        let mut calls: Vec<(&str, serde_json::Value)> = Vec::with_capacity(4);
        if self.network == Network::Mainnet {
            calls.push(("server.features", serde_json::json!([])));
        }
        let base = calls.len();
        calls.push((
            "blockchain.scripthash.get_balance",
            serde_json::json!([scripthash]),
        ));
        calls.push((
            "blockchain.scripthash.listunspent",
            serde_json::json!([scripthash]),
        ));
        calls.push(("blockchain.headers.subscribe", serde_json::json!([])));
        let out = self.batch(&calls)?;
        if self.network == Network::Mainnet {
            let (_, genesis) = parse_features(&out[0])?;
            check_genesis(self.network, &genesis)?;
        }
        let balance = parse_balance(&out[base])?;
        let arr = out[base + 1]
            .as_array()
            .ok_or_else(|| ChainError::Parse("listunspent is not an array".to_string()))?;
        let unspent: Result<Vec<ElectrumUnspent>, ChainError> =
            arr.iter().map(parse_unspent).collect();
        let height = parse_height(&out[base + 2])?;
        Ok((balance, spk, unspent?, height))
    }

    /// `server.version` handshake → `(server_version, protocol_version)`.
    pub fn live_server_version(&self) -> Result<(String, String), ChainError> {
        let v = self.call(
            "server.version",
            serde_json::json!([CLIENT_NAME, PROTOCOL_WANT]),
        )?;
        let arr = v
            .as_array()
            .ok_or_else(|| ChainError::Parse("server.version is not an array".to_string()))?;
        let get = |i: usize| {
            arr.get(i)
                .and_then(|x| x.as_str())
                .map(|s| s.to_string())
                .ok_or_else(|| {
                    ChainError::Parse("server.version entry is not a string".to_string())
                })
        };
        Ok((get(0)?, get(1)?))
    }

    /// Chain height via `blockchain.headers.subscribe`.
    pub fn live_height(&self) -> Result<u32, ChainError> {
        let v = self.call("blockchain.headers.subscribe", serde_json::json!([]))?;
        parse_height(&v)
    }

    /// `(confirmed_koinu, unconfirmed_koinu)` for a P2PKH address.
    pub fn live_balance(&self, address: &str) -> Result<(i64, i64), ChainError> {
        let (_, scripthash) = address_spk_and_scripthash(address, self.network)?;
        let v = self.call(
            "blockchain.scripthash.get_balance",
            serde_json::json!([scripthash]),
        )?;
        parse_balance(&v)
    }

    /// Raw listunspent entries + rebuilt scriptPubKey (heights preserved).
    pub fn live_unspent(
        &self,
        address: &str,
    ) -> Result<(Vec<u8>, Vec<ElectrumUnspent>), ChainError> {
        let (spk, scripthash) = address_spk_and_scripthash(address, self.network)?;
        Ok((spk, self.live_unspent_for_scripthash(&scripthash)?))
    }

    /// Listunspent for a raw scripthash (also serves non-P2PKH scripts such
    /// as the shared P2SH carrier script, which address lookup refuses).
    pub fn live_unspent_for_scripthash(
        &self,
        scripthash: &str,
    ) -> Result<Vec<ElectrumUnspent>, ChainError> {
        let v = self.call(
            "blockchain.scripthash.listunspent",
            serde_json::json!([scripthash]),
        )?;
        let arr = v
            .as_array()
            .ok_or_else(|| ChainError::Parse("listunspent is not an array".to_string()))?;
        arr.iter().map(parse_unspent).collect()
    }

    /// Spendable UTXOs for a P2PKH address (scriptPubKey rebuilt from it).
    pub fn live_utxos(&self, address: &str) -> Result<Vec<Utxo>, ChainError> {
        let (spk, entries) = self.live_unspent(address)?;
        entries
            .iter()
            .map(|u| {
                Ok(Utxo {
                    txid_serial: crate::transaction::txid_hex_to_serial(&u.tx_hash)
                        .map_err(|_| ChainError::Parse("unspent.tx_hash bad".to_string()))?,
                    vout: u.tx_pos,
                    script_pubkey: spk.clone(),
                    value_koinu: u.value_koinu,
                })
            })
            .collect()
    }

    /// History entries for a scripthash (oldest first on most servers).
    pub fn live_history(&self, scripthash: &str) -> Result<Vec<TxHistoryEntry>, ChainError> {
        let v = self.call(
            "blockchain.scripthash.get_history",
            serde_json::json!([scripthash]),
        )?;
        let arr = v
            .as_array()
            .ok_or_else(|| ChainError::Parse("get_history is not an array".to_string()))?;
        arr.iter().map(parse_history_entry).collect()
    }

    /// Height of `txid` inside one scripthash history, or `None` when absent
    /// or when the server refuses (e.g. ElectrumX `history too large` for
    /// the shared carrier script — callers try the next scripthash).
    fn height_in_history(&self, scripthash: &str, txid_hex: &str) -> Option<i64> {
        match self.live_history(scripthash) {
            Ok(entries) => entries
                .iter()
                .find(|e| e.tx_hash.eq_ignore_ascii_case(txid_hex))
                .map(|e| e.height),
            Err(_) => None,
        }
    }

    /// Per-leg statuses for a commit/reveal pair with confirmation heights.
    /// Heights resolve through the pair's OWN P2PKH scripts (input-0 script,
    /// TX_C outputs, TX_R outputs) — never the shared carrier script, whose
    /// history real servers refuse as `too large`. Legs found at no height
    /// fall back to raw-tx presence (mempool) or unseen.
    pub fn live_pair_statuses(
        &self,
        txc_hex: &str,
        txr_hex: Option<&str>,
        input0_spk: &[u8],
    ) -> Result<(super::TxStatus, Option<super::TxStatus>), ChainError> {
        use super::TxStatus;
        let status_of = |txid: &str, scripthashes: &[String]| -> Result<TxStatus, ChainError> {
            for sh in scripthashes {
                match self.height_in_history(sh, txid) {
                    Some(h) if h > 0 => {
                        return Ok(TxStatus::Mined {
                            block_height: h as u32,
                        })
                    }
                    Some(_) => return Ok(TxStatus::Mempool),
                    None => continue,
                }
            }
            match self.live_raw_tx(txid)? {
                Some(_) => Ok(TxStatus::Mempool),
                None => Ok(TxStatus::Unseen),
            }
        };
        let txc_raw = hex::decode(txc_hex)
            .map_err(|_| ChainError::Parse("stored TX_C is not hex".to_string()))?;
        let txc = crate::transaction::parse_legacy(&txc_raw)
            .map_err(|e| ChainError::Parse(format!("stored TX_C: {e}")))?;
        let txc_txid = txc.txid_hex();
        let mut txc_sh = vec![scripthash_hex(input0_spk)];
        txc_sh.extend(txc.vout.iter().map(|o| scripthash_hex(&o.script_pubkey)));
        let txc_status = status_of(&txc_txid, &txc_sh)?;
        let txr_status = match txr_hex {
            Some(hex_str) => {
                let raw = hex::decode(hex_str)
                    .map_err(|_| ChainError::Parse("stored TX_R is not hex".to_string()))?;
                let txr = crate::transaction::parse_legacy(&raw)
                    .map_err(|e| ChainError::Parse(format!("stored TX_R: {e}")))?;
                let sh: Vec<String> = txr
                    .vout
                    .iter()
                    .map(|o| scripthash_hex(&o.script_pubkey))
                    .collect();
                Some(status_of(&txr.txid_hex(), &sh)?)
            }
            None => None,
        };
        Ok((txc_status, txr_status))
    }

    /// Raw tx hex by display txid, or `None` when the server has no such tx.
    pub fn live_raw_tx(&self, txid_hex: &str) -> Result<Option<String>, ChainError> {
        if txid_hex.len() != 64 || hex::decode(txid_hex).is_err() {
            return Err(ChainError::Parse("txid must be 64 hex chars".to_string()));
        }
        match self.call("blockchain.transaction.get", serde_json::json!([txid_hex])) {
            Ok(v) => v
                .as_str()
                .map(|s| Some(s.to_string()))
                .ok_or_else(|| ChainError::Parse("transaction.get is not hex".to_string())),
            Err(ChainError::Rpc { message, .. })
                if message.to_ascii_lowercase().contains("no such") =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    /// Broadcast raw tx hex. Returns the display txid. Policy-gated.
    pub fn live_broadcast(
        &self,
        policy: &BroadcastPolicy,
        raw_tx_hex: &str,
        confirm: BroadcastConfirm,
    ) -> Result<String, ChainError> {
        policy.check(confirm)?;
        let raw = hex::decode(raw_tx_hex)
            .map_err(|_| ChainError::Parse("broadcast body is not hex".to_string()))?;
        // Well-formedness check before touching the network (same as mock).
        crate::transaction::parse_legacy(&raw)
            .map_err(|e| ChainError::Parse(format!("broadcast body: {e}")))?;
        let v = self.call(
            "blockchain.transaction.broadcast",
            serde_json::json!([raw_tx_hex]),
        )?;
        let txid = v
            .as_str()
            .ok_or_else(|| ChainError::Parse("broadcast reply is not a txid".to_string()))?;
        if txid.len() != 64 || hex::decode(txid).is_err() {
            return Err(ChainError::Parse(
                "broadcast reply is not a 64-hex txid".to_string(),
            ));
        }
        Ok(txid.to_string())
    }
}

// ---------------------------------------------------------------------------
// ChainProvider adapter
// ---------------------------------------------------------------------------

/// Electrum backend: the only provider with an address index (`utxos_for`).
#[derive(Debug, Clone)]
pub struct ElectrumProvider {
    network: Network,
    client: ElectrumClient,
    policy: BroadcastPolicy,
}

impl ElectrumProvider {
    pub fn new(network: Network, endpoint: &str) -> Result<Self, ChainError> {
        Ok(Self {
            network,
            client: ElectrumClient::new(network, endpoint)?,
            policy: BroadcastPolicy {
                network,
                require_confirm: true,
                allow_mainnet_broadcast: false,
            },
        })
    }

    pub fn with_policy(mut self, policy: BroadcastPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn client(&self) -> &ElectrumClient {
        &self.client
    }
}

impl ChainProvider for ElectrumProvider {
    fn backend_name(&self) -> &'static str {
        "electrum"
    }

    fn network(&self) -> Network {
        self.network
    }

    fn chain_height(&self) -> Result<u32, ChainError> {
        self.client.live_height()
    }

    fn utxos_for(&self, address: &str) -> Result<Vec<Utxo>, ChainError> {
        self.client.live_utxos(address)
    }

    fn raw_tx(&self, txid_hex: &str) -> Result<Option<String>, ChainError> {
        self.client.live_raw_tx(txid_hex)
    }

    fn broadcast(&self, raw_tx_hex: &str, confirm: BroadcastConfirm) -> Result<String, ChainError> {
        self.client
            .live_broadcast(&self.policy, raw_tx_hex, confirm)
    }

    // NOTE: no tx_status override. Confirmation heights resolve through the
    // pair's own scripts (see live_pair_statuses): the shared carrier
    // script's history is refused as `too large` by real ElectrumX servers,
    // so the default raw-presence check is the honest generic answer.
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    const TESTNET_GEN_ADDR: &str = "nesRpRaAbTDmZHwmzBkLd2AtF7Z9L9z5S2";
    const MAINNET_ADDR: &str = "DEHJELKTHAHkvn6dHVAAgSARCVbbf2vay7";

    #[test]
    fn endpoint_parsing_and_plaintext_refusal() {
        let e = parse_endpoint("ssl://dogecoin.stackwallet.com:50022").unwrap();
        assert_eq!(
            e,
            ElectrumEndpoint {
                host: "dogecoin.stackwallet.com".to_string(),
                port: 50022,
                tls: true,
            }
        );
        // Loopback plaintext is allowed (own node, no privacy leak off-host).
        assert!(!parse_endpoint("tcp://127.0.0.1:50001").unwrap().tls);
        assert!(parse_endpoint("tcp://localhost:50001").is_ok());
        assert!(parse_endpoint("tcp://[::1]:50001").is_ok());
        // Remote plaintext is refused, not warned about.
        assert!(parse_endpoint("tcp://dogecoin.stackwallet.com:50022").is_err());
        // No default port: a wrong guess would aim at the wrong network.
        assert!(parse_endpoint("ssl://dogecoin.stackwallet.com").is_err());
        assert!(parse_endpoint("https://dogecoin.stackwallet.com:50022").is_err());
        assert!(parse_endpoint("ssl://:50022").is_err());
        assert!(parse_endpoint("ssl://host:notaport").is_err());
    }

    #[test]
    fn scripthash_vectors_match_python_hashlib_oracle() {
        // Independent oracle: python3 hashlib.sha256(script)[::-1].hex().
        let gen_hash = hex::decode("751e76e8199196d454941c45d1b3a323f1433bd6").unwrap();
        let mut h = [0u8; 20];
        h.copy_from_slice(&gen_hash);
        assert_eq!(
            scripthash_hex(&wallet::p2pkh_script(&h)),
            "8bd2c4f79944cd6a3cb1730cf92c513ae259eb271d81918457f3753eebe14a3f"
        );
        let (spk, sh) = address_spk_and_scripthash(MAINNET_ADDR, Network::Mainnet).unwrap();
        assert_eq!(
            spk,
            hex::decode("76a91464463807a9baaa5b054e5b482e38fa61ad9a3c7088ac").unwrap()
        );
        assert_eq!(
            sh,
            "de60600b4b277d32256b72b1ab331184e570ef784e6fc61416ea78e75b3be21e"
        );
        // Wrong network / bad checksum refused explicitly.
        assert!(address_spk_and_scripthash(TESTNET_GEN_ADDR, Network::Mainnet).is_err());
        assert!(address_spk_and_scripthash(MAINNET_ADDR, Network::Testnet).is_err());
        assert!(
            address_spk_and_scripthash("DEHJELKTHAHkvn6dHVAAgSARCVbbf2vay8", Network::Mainnet)
                .is_err()
        );
    }

    #[test]
    fn request_and_response_codec() {
        let line = request_line(&[(7, "server.version", serde_json::json!(["a", "1.4"]))]);
        let v: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["id"], 7);
        assert_eq!(v["method"], "server.version");
        let batch = request_line(&[
            (0, "server.features", serde_json::json!([])),
            (1, "blockchain.headers.subscribe", serde_json::json!([])),
        ]);
        let v: serde_json::Value = serde_json::from_str(batch.trim()).unwrap();
        assert!(v.is_array() && v.as_array().unwrap().len() == 2);

        let ok = br#"{"id":0,"result":{"height":42,"hex":"00"}}"#;
        assert_eq!(parse_response(ok, 0).unwrap()["height"], 42);
        // Batch replies matched by id even when out of order.
        let out_of_order =
            br#"[{"id":1,"result":{"height":7,"hex":"00"}},{"id":0,"result":{"a":1}}]"#;
        assert_eq!(parse_response(out_of_order, 1).unwrap()["height"], 7);
        assert!(parse_response(out_of_order, 2).is_err());
        // Server errors map to ChainError::Rpc with code + message.
        let err = br#"{"id":0,"error":{"code":2,"message":"No such mempool or blockchain transaction."}}"#;
        assert!(matches!(
            parse_response(err, 0),
            Err(ChainError::Rpc { code: 2, .. })
        ));
        assert!(parse_response(br#"{"id":9,"result":1}"#, 0).is_err());
        assert!(parse_response(br#"{"id":0}"#, 0).is_err());
        assert!(parse_response(b"not json", 0).is_err());
    }

    #[test]
    fn field_parsers_reject_garbage() {
        assert_eq!(
            parse_balance(&serde_json::json!({"confirmed": 5, "unconfirmed": -2})).unwrap(),
            (5, -2)
        );
        assert!(parse_balance(&serde_json::json!({"confirmed": "5"})).is_err());
        assert!(parse_balance(&serde_json::json!({})).is_err());
        let u = parse_unspent(
            &serde_json::json!({"height": 0, "tx_hash": "ab".repeat(32), "tx_pos": 3, "value": 100}),
        )
        .unwrap();
        assert_eq!((u.tx_pos, u.value_koinu, u.height), (3, 100, 0));
        assert!(parse_unspent(
            &serde_json::json!({"height": 1, "tx_hash": "zz", "tx_pos": 0, "value": 1})
        )
        .is_err());
        assert_eq!(
            parse_height(&serde_json::json!({"height": 6486509, "hex": "aa"})).unwrap(),
            6486509
        );
        // Fixture: real server.features body observed on dogecoin.stackwallet.com.
        let feats: serde_json::Value = serde_json::from_str(
            r#"{"hosts":{},"pruning":null,"server_version":"ElectrumX 1.16.0","protocol_min":"1.4","protocol_max":"1.4.2","genesis_hash":"1a91e3dace36e2be3bf030a65679fe821aa1d6ef92e7c9902eb318182c355691","hash_function":"sha256","services":[]}"#,
        )
        .unwrap();
        let (ver, genesis) = parse_features(&feats).unwrap();
        assert_eq!(ver, "ElectrumX 1.16.0");
        assert_eq!(genesis, MAINNET_GENESIS);
        assert!(check_genesis(Network::Mainnet, &genesis).is_ok());
        assert!(check_genesis(Network::Mainnet, &"00".repeat(32)).is_err());
        // Other networks: operator responsibility (documented, like core-rpc).
        assert!(check_genesis(Network::Testnet, &"00".repeat(32)).is_ok());
    }

    /// One-shot loopback Electrum stub: canned `listunspent` reply, no TLS.
    #[test]
    fn loopback_listunspent_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req.contains("blockchain.scripthash.listunspent"));
            let reply = format!(
                "{{\"id\":0,\"result\":[{{\"height\":100,\"tx_hash\":\"{}\",\"tx_pos\":1,\"value\":500000000}}]}}\n",
                "ab".repeat(32)
            );
            s.write_all(reply.as_bytes()).unwrap();
        });
        let client = ElectrumClient::new(Network::Testnet, &format!("tcp://{addr}")).unwrap();
        let utxos = client.live_utxos(TESTNET_GEN_ADDR).unwrap();
        assert_eq!(utxos.len(), 1);
        assert_eq!(utxos[0].vout, 1);
        assert_eq!(utxos[0].value_koinu, 500_000_000);
        assert_eq!(utxos[0].txid_serial, [0xab; 32]);
        let (_, hash) = wallet::decode_address(TESTNET_GEN_ADDR).unwrap();
        assert_eq!(utxos[0].script_pubkey, wallet::p2pkh_script(&hash));
        server.join().unwrap();
    }

    /// Loopback batch snapshot: balance + unspent + height in one reply.
    #[test]
    fn loopback_snapshot_batch_roundtrip() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = vec![0u8; 4096];
            let n = s.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            assert!(req.contains("get_balance") && req.contains("listunspent"));
            let reply = format!(
                "[{{\"id\":0,\"result\":{{\"confirmed\":7,\"unconfirmed\":0}}}},\
                 {{\"id\":1,\"result\":[{{\"height\":9,\"tx_hash\":\"{}\",\"tx_pos\":0,\"value\":7}}]}},\
                 {{\"id\":2,\"result\":{{\"height\":99,\"hex\":\"aa\"}}}}]\n",
                "cd".repeat(32)
            );
            s.write_all(reply.as_bytes()).unwrap();
        });
        let client = ElectrumClient::new(Network::Testnet, &format!("tcp://{addr}")).unwrap();
        let ((confirmed, unconfirmed), spk, unspent, height) =
            client.live_snapshot(TESTNET_GEN_ADDR).unwrap();
        assert_eq!((confirmed, unconfirmed, height), (7, 0, 99));
        assert_eq!(unspent.len(), 1);
        assert_eq!(unspent[0].tx_hash, "cd".repeat(32));
        assert_eq!(spk.len(), 25);
        server.join().unwrap();
    }

    #[test]
    fn history_parser_accepts_mempool_and_mined() {
        let mined = parse_history_entry(
            &serde_json::json!({"tx_hash": "ab".repeat(32), "height": 6488607}),
        )
        .unwrap();
        assert_eq!((mined.tx_hash, mined.height), ("ab".repeat(32), 6488607));
        // Mempool heights (0/-1) parse; garbage rejected.
        assert_eq!(
            parse_history_entry(&serde_json::json!({"tx_hash": "ab".repeat(32), "height": -1}))
                .unwrap()
                .height,
            -1
        );
        assert!(parse_history_entry(&serde_json::json!({"tx_hash": "zz", "height": 1})).is_err());
        assert!(parse_history_entry(&serde_json::json!({"tx_hash": "ab".repeat(32)})).is_err());
        // The shared carrier scripthash is stable (history anchor for pairs).
        let sh = scripthash_hex(&crate::carrier::CARRIER_SPK);
        assert_eq!(sh.len(), 64);
        assert_eq!(sh, scripthash_hex(&crate::carrier::CARRIER_SPK));
    }

    #[test]
    fn broadcast_policy_refuses_before_any_network_io() {
        // Unreachable port: a refusal must arrive without connecting.
        let client = ElectrumClient::new(Network::Testnet, "tcp://127.0.0.1:1").unwrap();
        let open = BroadcastPolicy {
            network: Network::Testnet,
            require_confirm: true,
            allow_mainnet_broadcast: false,
        };
        assert!(matches!(
            client.live_broadcast(&open, &"00".repeat(60), BroadcastConfirm::none()),
            Err(ChainError::Refused(_))
        ));
        let locked = BroadcastPolicy {
            network: Network::Mainnet,
            require_confirm: false,
            allow_mainnet_broadcast: false,
        };
        assert!(matches!(
            client.live_broadcast(&locked, &"00".repeat(60), BroadcastConfirm::confirmed()),
            Err(ChainError::Refused(_))
        ));
    }

    /// Live read-only check against a public mainnet server (manual only:
    /// `cargo test -- --ignored`). Excluded from the default suite so tests
    /// stay offline. Reads only — no broadcast.
    #[test]
    #[ignore]
    fn live_electrum_mainnet_lookup() {
        let client =
            ElectrumClient::new(Network::Mainnet, "ssl://dogecoin.stackwallet.com:50022").unwrap();
        let (server, proto) = client.live_server_version().unwrap();
        assert!(server.contains("Electrum"), "unexpected server {server}");
        assert!(!proto.is_empty());
        let (_, genesis) = client.live_features().unwrap();
        assert_eq!(genesis, MAINNET_GENESIS);
        let height = client.live_height().unwrap();
        assert!(height > 6_000_000, "unexpected height {height}");
        let (confirmed, unconfirmed) = client.live_balance(MAINNET_ADDR).unwrap();
        assert!(confirmed >= 0, "negative confirmed {confirmed}");
        let utxos = client.live_utxos(MAINNET_ADDR).unwrap();
        for u in &utxos {
            assert!(u.value_koinu >= 0);
            assert_eq!(u.script_pubkey.len(), 25);
        }
        let _ = unconfirmed;
    }
}

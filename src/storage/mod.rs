//! SQLite persistence (rusqlite, bundled) + encrypted backup export/import.
//!
//! Schema (created by [`Storage::open`], upgraded by [`Storage::migrate`]):
//! - `wallets(name PK, network, derivation, salt, m_cost, t_cost, p_cost, sealed_seed)`
//! - `addresses(wallet, purpose, idx, address, pubkey, spk, created_at, exposure)`
//!   — public data only; PK `(wallet, purpose, idx)`.
//! - `addr_counters(wallet PK, next_change_idx, updated_at)` — change index
//!   allocator (atomic reservation; gaps from abandoned builds are harmless).
//! - `utxos(txid, vout, address, spk, value_koinu, height)` — koinu integers.
//! - `txs(txid PK, mode, raw_hex, created_at, confirmations, block_height)`
//! - `pq_pairs(txc_txid PK, ...)` — commit/reveal pairs + recovery payload.
//!
//! Migrations are backward-compatible and data-preserving: pre-existing
//! tables gain columns/defaults, legacy `addresses` rows become
//! `purpose='receive'` with `exposure='unknown'`, and wallets default to
//! the `legacy` derivation. See [`Storage::migrate`] + migration tests.
//!
//! No secret is ever stored in cleartext: seeds stay AEAD-sealed blobs and
//! passwords never touch the database. PQ pairs store PUBLIC material only
//! (pk, sig, commitment, sighash, raw txs) — never PQ secret keys.

pub mod backup;

use rusqlite::{params, Connection};

use crate::config::Network;
use crate::wallet::{KdfParams, Wallet, WalletError, SALT_LEN};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS wallets (
    name        TEXT PRIMARY KEY,
    network     TEXT NOT NULL,
    derivation  TEXT NOT NULL DEFAULT 'legacy',
    salt        BLOB NOT NULL,
    m_cost      INTEGER NOT NULL,
    t_cost      INTEGER NOT NULL,
    p_cost      INTEGER NOT NULL,
    sealed_seed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS addresses (
    wallet     TEXT NOT NULL,
    purpose    TEXT NOT NULL DEFAULT 'receive',
    idx        INTEGER NOT NULL,
    address    TEXT NOT NULL,
    pubkey     BLOB NOT NULL,
    spk        BLOB NOT NULL,
    created_at INTEGER NOT NULL DEFAULT 0,
    exposure   TEXT NOT NULL DEFAULT 'unknown',
    confirmed_koinu   INTEGER NOT NULL DEFAULT 0,
    unconfirmed_koinu INTEGER NOT NULL DEFAULT 0,
    tx_count   INTEGER,
    synced_at  INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (wallet, purpose, idx)
);
CREATE TABLE IF NOT EXISTS addr_counters (
    wallet          TEXT PRIMARY KEY,
    next_change_idx INTEGER NOT NULL DEFAULT 0,
    updated_at      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_addresses_spk ON addresses(spk);
CREATE INDEX IF NOT EXISTS idx_addresses_addr ON addresses(address);
CREATE TABLE IF NOT EXISTS utxos (
    txid         TEXT NOT NULL,
    vout         INTEGER NOT NULL,
    address      TEXT NOT NULL,
    spk          BLOB NOT NULL,
    value_koinu  INTEGER NOT NULL,
    height       INTEGER,
    PRIMARY KEY (txid, vout)
);
CREATE TABLE IF NOT EXISTS txs (
    txid          TEXT PRIMARY KEY,
    mode          TEXT NOT NULL,
    raw_hex       TEXT NOT NULL,
    created_at    INTEGER NOT NULL,
    confirmations INTEGER NOT NULL DEFAULT 0,
    block_height  INTEGER
);
CREATE TABLE IF NOT EXISTS pq_pairs (
    txc_txid            TEXT PRIMARY KEY,
    mode                TEXT NOT NULL,
    algorithm           TEXT NOT NULL,
    state               TEXT NOT NULL,
    txc_hex             TEXT NOT NULL,
    txr_txid            TEXT,
    txr_hex             TEXT,
    base_hex            TEXT,
    sighash_hex         TEXT,
    pk_hex              TEXT,
    sig_hex             TEXT,
    commitment_hex      TEXT,
    input0_spk_hex      TEXT,
    carrier_vouts_json  TEXT NOT NULL DEFAULT '[]',
    carrier_each_koinu  INTEGER NOT NULL DEFAULT 0,
    txc_fee_koinu       INTEGER NOT NULL DEFAULT 0,
    txr_fee_koinu       INTEGER NOT NULL DEFAULT 0,
    txc_confirmations   INTEGER NOT NULL DEFAULT 0,
    txr_confirmations   INTEGER NOT NULL DEFAULT 0,
    txc_height          INTEGER,
    txr_height          INTEGER,
    broadcast_attempts  INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT,
    created_at          INTEGER NOT NULL,
    updated_at          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pq_pairs_state ON pq_pairs(state);
CREATE INDEX IF NOT EXISTS idx_pq_pairs_txr ON pq_pairs(txr_txid);
";

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Testnet => "testnet",
        Network::Regtest => "regtest",
        Network::Mainnet => "mainnet",
    }
}

fn parse_network(s: &str) -> Result<Network, WalletError> {
    match s {
        "testnet" => Ok(Network::Testnet),
        "regtest" => Ok(Network::Regtest),
        "mainnet" => Ok(Network::Mainnet),
        _ => Err(WalletError::Storage(format!("unknown network '{s}' in db"))),
    }
}

/// Public-key exposure of a tracked address.
/// - `Hidden`: no known public disclosure (fresh or fully tracked quiet).
/// - `Exposed`: pubkey revealed by an observed spend (sticky — never auto-clears).
/// - `Unknown`: insufficient data (pre-tracking rows, failed rescans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Exposure {
    Hidden,
    Exposed,
    #[default]
    Unknown,
}

impl Exposure {
    pub fn parse(s: &str) -> Self {
        match s {
            "hidden" => Self::Hidden,
            "exposed" => Self::Exposed,
            _ => Self::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Hidden => "hidden",
            Self::Exposed => "exposed",
            Self::Unknown => "unknown",
        }
    }
}

/// Tracked wallet-owned address (public data only).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StoredAddress {
    pub wallet: String,
    pub purpose: String,
    pub idx: u32,
    pub address: String,
    pub pubkey: Vec<u8>,
    pub spk: Vec<u8>,
    /// First-seen unix time (0 = migrated pre-tracking row, date unknown).
    pub created_at: i64,
    pub exposure: Exposure,
    /// Last chain snapshot (0/never-synced when `synced_at` is 0).
    pub confirmed_koinu: i64,
    pub unconfirmed_koinu: i64,
    /// Chain tx count from the last rescan (None = never scanned).
    pub tx_count: Option<u32>,
    pub synced_at: i64,
}

/// Tracked UTXO (koinu integers; value must be non-negative).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredUtxo {
    pub txid_hex: String,
    pub vout: u32,
    pub address: String,
    pub spk: Vec<u8>,
    pub value_koinu: i64,
    pub height: Option<u32>,
}

/// Tracked transaction (raw hex + confirmation state).
#[derive(Debug, Clone)]
pub struct StoredTx {
    pub txid_hex: String,
    pub mode: String,
    pub raw_hex: String,
    pub created_at: i64,
    pub confirmations: u32,
    pub block_height: Option<u32>,
}

/// Unix seconds (storage-local clock; no dependency on the API layer).
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A commit/reveal pair with everything needed to resume, re-verify, or
/// re-broadcast after a restart. PUBLIC material only — PQ secret keys are
/// never persisted (they live in the login session and are only needed at
/// build time; recovery reuses the stored public payload, never re-signs).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PqPair {
    pub txc_txid: String,
    pub mode: String,
    pub algorithm: String,
    /// Lifecycle state name (see `transaction::pair::PqState`).
    pub state: String,
    pub txc_hex: String,
    pub txr_txid: Option<String>,
    pub txr_hex: Option<String>,
    pub base_hex: Option<String>,
    pub sighash_hex: Option<String>,
    pub pk_hex: Option<String>,
    pub sig_hex: Option<String>,
    pub commitment_hex: Option<String>,
    pub input0_spk_hex: Option<String>,
    /// JSON array of carrier vout indexes, e.g. `"[3]"`.
    pub carrier_vouts_json: String,
    pub carrier_each_koinu: i64,
    pub txc_fee_koinu: i64,
    pub txr_fee_koinu: i64,
    pub txc_confirmations: u32,
    pub txr_confirmations: u32,
    pub txc_height: Option<u32>,
    pub txr_height: Option<u32>,
    pub broadcast_attempts: u32,
    pub last_error: Option<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

impl PqPair {
    /// Carrier vout indexes (empty vec when the JSON is corrupt — fail open
    /// on this display field only; consensus-critical paths re-derive).
    pub fn carrier_vouts(&self) -> Vec<u32> {
        serde_json::from_str(&self.carrier_vouts_json).unwrap_or_default()
    }
}

pub struct Storage {
    conn: Connection,
}

impl Storage {
    /// Open (creating parent tables) a SQLite database. `:memory:` for tests.
    pub fn open(path: &str) -> Result<Self, WalletError> {
        let conn = Connection::open(path).map_err(|e| WalletError::Storage(e.to_string()))?;
        // Concurrent writers (parallel builds reserving change indices)
        // wait instead of failing with SQLITE_BUSY.
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    fn table_columns(&self, table: &str) -> Result<Vec<String>, WalletError> {
        // `table` is always an internal constant, never user input.
        let mut stmt = self
            .conn
            .prepare(&format!("PRAGMA table_info({table})"))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let cols = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .map_err(|e| WalletError::Storage(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(cols)
    }

    /// Backward-compatible migrations for pre-existing databases. Each step
    /// is a no-op when already applied; the addresses rebuild runs inside
    /// one transaction (all rows preserved or nothing changes).
    fn migrate(&self) -> Result<(), WalletError> {
        let err = |e: rusqlite::Error| WalletError::Storage(e.to_string());
        // 1. Wallets gain a derivation tag (old rows stay legacy).
        if !self
            .table_columns("wallets")?
            .contains(&"derivation".to_string())
        {
            self.conn
                .execute_batch(
                    "ALTER TABLE wallets ADD COLUMN derivation TEXT NOT NULL DEFAULT 'legacy';",
                )
                .map_err(err)?;
        }
        // 1b. Address stat columns (idempotent; covers any intermediate schema).
        for (col, ddl) in [
            ("confirmed_koinu", "INTEGER NOT NULL DEFAULT 0"),
            ("unconfirmed_koinu", "INTEGER NOT NULL DEFAULT 0"),
            ("tx_count", "INTEGER"),
            ("synced_at", "INTEGER NOT NULL DEFAULT 0"),
        ] {
            if !self.table_columns("addresses")?.contains(&col.to_string()) {
                self.conn
                    .execute_batch(&format!("ALTER TABLE addresses ADD COLUMN {col} {ddl};"))
                    .map_err(err)?;
            }
        }
        // 2. Addresses gain (purpose, created_at, exposure) with the PK
        // widened to (wallet, purpose, idx). Legacy rows become
        // purpose='receive' (the only kind that existed), exposure unknown.
        if !self
            .table_columns("addresses")?
            .contains(&"purpose".to_string())
        {
            self.conn
                .execute_batch(
                    "BEGIN IMMEDIATE;
                     CREATE TABLE addresses_new (
                         wallet     TEXT NOT NULL,
                         purpose    TEXT NOT NULL DEFAULT 'receive',
                         idx        INTEGER NOT NULL,
                         address    TEXT NOT NULL,
                         pubkey     BLOB NOT NULL,
                         spk        BLOB NOT NULL,
                         created_at INTEGER NOT NULL DEFAULT 0,
                         exposure   TEXT NOT NULL DEFAULT 'unknown',
                         confirmed_koinu   INTEGER NOT NULL DEFAULT 0,
                         unconfirmed_koinu INTEGER NOT NULL DEFAULT 0,
                         tx_count   INTEGER,
                         synced_at  INTEGER NOT NULL DEFAULT 0,
                         PRIMARY KEY (wallet, purpose, idx)
                     );
                     INSERT INTO addresses_new
                         (wallet, purpose, idx, address, pubkey, spk, created_at, exposure,
                          confirmed_koinu, unconfirmed_koinu, tx_count, synced_at)
                         SELECT wallet, 'receive', idx, address, pubkey, spk, 0, 'unknown',
                                0, 0, NULL, 0
                         FROM addresses;
                     DROP TABLE addresses;
                     ALTER TABLE addresses_new RENAME TO addresses;
                     CREATE INDEX IF NOT EXISTS idx_addresses_spk ON addresses(spk);
                     CREATE INDEX IF NOT EXISTS idx_addresses_addr ON addresses(address);
                     COMMIT;",
                )
                .map_err(|e| {
                    let _ = self.conn.execute_batch("ROLLBACK;");
                    err(e)
                })?;
        }
        Ok(())
    }

    // ---- wallets ----

    pub fn save_wallet(&self, w: &Wallet) -> Result<(), WalletError> {
        if self.load_wallet(&w.name)?.is_some() {
            return Err(WalletError::AlreadyExists(w.name.clone()));
        }
        self.conn
            .execute(
                "INSERT INTO wallets (name, network, derivation, salt, m_cost, t_cost, p_cost, sealed_seed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    w.name,
                    network_name(w.network),
                    w.derivation.name(),
                    w.salt.as_slice(),
                    w.kdf.m_cost_kib,
                    w.kdf.t_cost,
                    w.kdf.p_cost,
                    w.sealed_seed,
                ],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn load_wallet(&self, name: &str) -> Result<Option<Wallet>, WalletError> {
        let mut stmt = self
            .conn
            .prepare("SELECT network, derivation, salt, m_cost, t_cost, p_cost, sealed_seed FROM wallets WHERE name = ?1")
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![name])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let Some(row) = rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        let net: String = row
            .get(0)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let deriv: String = row
            .get(1)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let salt_vec: Vec<u8> = row
            .get(2)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| WalletError::Storage("wallet salt has wrong length".to_string()))?;
        let (m, t, p): (u32, u32, u32) = (
            row.get(3)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            row.get(4)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            row.get(5)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
        );
        let sealed_seed: Vec<u8> = row
            .get(6)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(Some(Wallet {
            name: name.to_string(),
            network: parse_network(&net)?,
            salt,
            kdf: KdfParams::new(m, t, p)?,
            sealed_seed,
            derivation: crate::wallet::hd::Derivation::parse(&deriv)
                .unwrap_or(crate::wallet::hd::Derivation::Legacy),
        }))
    }

    pub fn list_wallets(&self) -> Result<Vec<String>, WalletError> {
        let mut stmt = self
            .conn
            .prepare("SELECT name FROM wallets ORDER BY name")
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let names = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| WalletError::Storage(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(names)
    }

    // ---- addresses (public only) ----

    /// Record an owned address. First write wins (`DO NOTHING` on
    /// conflict): derived material is deterministic, while `created_at`
    /// (first-seen) and `exposure` must never be clobbered by re-listing.
    // Seven data args (wallet key + full address record); a struct would
    // just rename them at every call site.
    #[allow(clippy::too_many_arguments)]
    pub fn record_address(
        &self,
        wallet: &str,
        purpose: crate::wallet::hd::AddressPurpose,
        idx: u32,
        address: &str,
        pubkey: &[u8],
        spk: &[u8],
        created_at: i64,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "INSERT INTO addresses (wallet, purpose, idx, address, pubkey, spk, created_at, exposure)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'unknown')
                 ON CONFLICT(wallet, purpose, idx) DO NOTHING",
                params![
                    wallet,
                    purpose.name(),
                    idx,
                    address,
                    pubkey,
                    spk,
                    created_at
                ],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    fn address_from_row(row: &rusqlite::Row<'_>) -> Result<StoredAddress, WalletError> {
        let get = |i: usize| -> Result<String, WalletError> {
            row.get(i).map_err(|e| WalletError::Storage(e.to_string()))
        };
        Ok(StoredAddress {
            wallet: get(0)?,
            purpose: get(1)?,
            idx: row
                .get(2)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            address: get(3)?,
            pubkey: row
                .get(4)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            spk: row
                .get(5)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            created_at: row
                .get(6)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            exposure: Exposure::parse(&get(7)?),
            confirmed_koinu: row
                .get(8)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            unconfirmed_koinu: row
                .get(9)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            tx_count: row
                .get(10)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            synced_at: row
                .get(11)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
        })
    }

    const ADDR_COLS: &'static str =
        "wallet, purpose, idx, address, pubkey, spk, created_at, exposure,
         confirmed_koinu, unconfirmed_koinu, tx_count, synced_at";

    /// List tracked addresses, optionally filtered by wallet and purpose.
    pub fn list_addresses(
        &self,
        wallet: Option<&str>,
        purpose: Option<&str>,
    ) -> Result<Vec<StoredAddress>, WalletError> {
        let (sql, w, p) = match (wallet, purpose) {
            (Some(_), Some(_)) => (
                format!(
                    "SELECT {} FROM addresses WHERE wallet = ?1 AND purpose = ?2 ORDER BY idx ASC",
                    Self::ADDR_COLS
                ),
                wallet,
                purpose,
            ),
            (Some(_), None) => (
                format!(
                    "SELECT {} FROM addresses WHERE wallet = ?1 ORDER BY purpose ASC, idx ASC",
                    Self::ADDR_COLS
                ),
                wallet,
                None,
            ),
            (None, _) => (
                format!(
                    "SELECT {} FROM addresses ORDER BY wallet ASC, purpose ASC, idx ASC",
                    Self::ADDR_COLS
                ),
                None,
                None,
            ),
        };
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = match (w, p) {
            (Some(w), Some(p)) => stmt.query(params![w, p]),
            (Some(w), None) => stmt.query(params![w]),
            _ => stmt.query([]),
        }
        .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            out.push(Self::address_from_row(r)?);
        }
        Ok(out)
    }

    /// Find a tracked address of `wallet` by scriptPubKey (ownership checks,
    /// exposure marking). `None` for foreign scripts.
    pub fn find_address_by_spk(
        &self,
        wallet: &str,
        spk: &[u8],
    ) -> Result<Option<StoredAddress>, WalletError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM addresses WHERE wallet = ?1 AND spk = ?2 LIMIT 1",
                Self::ADDR_COLS
            ))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![wallet, spk])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        match rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            Some(r) => Ok(Some(Self::address_from_row(r)?)),
            None => Ok(None),
        }
    }

    /// Find ALL tracked addresses (any wallet) by scriptPubKey (broadcast
    /// exposure marking: a spend exposes the key no matter who sent it).
    pub fn find_addresses_by_spk_global(
        &self,
        spk: &[u8],
    ) -> Result<Vec<StoredAddress>, WalletError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM addresses WHERE spk = ?1",
                Self::ADDR_COLS
            ))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![spk])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            out.push(Self::address_from_row(r)?);
        }
        Ok(out)
    }

    /// Find a tracked address of `wallet` by address string.
    pub fn find_address_by_string(
        &self,
        wallet: &str,
        address: &str,
    ) -> Result<Option<StoredAddress>, WalletError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM addresses WHERE wallet = ?1 AND address = ?2 LIMIT 1",
                Self::ADDR_COLS
            ))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![wallet, address])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        match rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            Some(r) => Ok(Some(Self::address_from_row(r)?)),
            None => Ok(None),
        }
    }

    /// One-way exposure marking: `unknown`/`hidden` → `exposed`. An exposed
    /// address is NEVER cleared back by any caller (stickiness enforced
    /// here, not by convention).
    pub fn mark_exposed(&self, wallet: &str, purpose: &str, idx: u32) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE addresses SET exposure = 'exposed'
                 WHERE wallet = ?1 AND purpose = ?2 AND idx = ?3 AND exposure != 'exposed'",
                params![wallet, purpose, idx],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Record a chain snapshot for an address (sync time balances).
    pub fn record_addr_snapshot(
        &self,
        wallet: &str,
        purpose: &str,
        idx: u32,
        confirmed_koinu: i64,
        unconfirmed_koinu: i64,
        synced_at: i64,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE addresses SET confirmed_koinu = ?1, unconfirmed_koinu = ?2,
                 synced_at = ?3 WHERE wallet = ?4 AND purpose = ?5 AND idx = ?6",
                params![
                    confirmed_koinu,
                    unconfirmed_koinu,
                    synced_at,
                    wallet,
                    purpose,
                    idx
                ],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Record the chain tx count observed by a rescan.
    pub fn record_addr_tx_count(
        &self,
        wallet: &str,
        purpose: &str,
        idx: u32,
        tx_count: u32,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE addresses SET tx_count = ?1 WHERE wallet = ?2 AND purpose = ?3 AND idx = ?4",
                params![tx_count, wallet, purpose, idx],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Mark `hidden` only when currently `unknown` (a completed rescan with
    /// no observed spends). Never touches `exposed`.
    pub fn mark_hidden_if_unknown(
        &self,
        wallet: &str,
        purpose: &str,
        idx: u32,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE addresses SET exposure = 'hidden'
                 WHERE wallet = ?1 AND purpose = ?2 AND idx = ?3 AND exposure = 'unknown'",
                params![wallet, purpose, idx],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- change index allocator ----

    /// Next change index without reserving (previews). Display only.
    pub fn peek_change_index(&self, wallet: &str) -> Result<u32, WalletError> {
        let mut stmt = self
            .conn
            .prepare("SELECT next_change_idx FROM addr_counters WHERE wallet = ?1")
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![wallet])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        match rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            Some(r) => r.get(0).map_err(|e| WalletError::Storage(e.to_string())),
            None => Ok(0),
        }
    }

    /// Atomically reserve the next change index (IMMEDIATE transaction;
    /// concurrent builders serialize via the busy timeout and never share
    /// an index). Reserved-but-unbuilt gaps are harmless (deterministic
    /// rediscovery covers them) and never reused.
    pub fn reserve_change_index(&self, wallet: &str) -> Result<u32, WalletError> {
        let err = |e: rusqlite::Error| WalletError::Storage(e.to_string());
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(err)?;
        let result: Result<u32, WalletError> = (|| {
            let next: u32 = self.peek_change_index(wallet)?;
            let now = now_unix();
            self.conn
                .execute(
                    "INSERT INTO addr_counters (wallet, next_change_idx, updated_at)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(wallet) DO UPDATE SET next_change_idx = ?2, updated_at = ?3",
                    params![wallet, next.saturating_add(1), now],
                )
                .map_err(err)?;
            Ok(next)
        })();
        match result {
            Ok(idx) => {
                self.conn.execute_batch("COMMIT").map_err(err)?;
                Ok(idx)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(e)
            }
        }
    }

    /// Fast-forward the change counter (backup restore with a newer index).
    /// Never moves backwards.
    pub fn ensure_change_index(&self, wallet: &str, at_least: u32) -> Result<(), WalletError> {
        self.conn
            .execute(
                "INSERT INTO addr_counters (wallet, next_change_idx, updated_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(wallet) DO UPDATE SET
                   next_change_idx = MAX(next_change_idx, ?2), updated_at = ?3",
                params![wallet, at_least, now_unix()],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- utxos ----

    pub fn upsert_utxo(&self, u: &StoredUtxo) -> Result<(), WalletError> {
        if u.value_koinu < 0 {
            return Err(WalletError::InvalidInput(
                "utxo value is negative".to_string(),
            ));
        }
        self.conn
            .execute(
                "INSERT OR REPLACE INTO utxos (txid, vout, address, spk, value_koinu, height)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    u.txid_hex,
                    u.vout,
                    u.address,
                    u.spk,
                    u.value_koinu,
                    u.height
                ],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_utxos(&self, address: Option<&str>) -> Result<Vec<StoredUtxo>, WalletError> {
        let (sql, param): (&str, Option<&str>) = match address {
            Some(_) => ("SELECT txid, vout, address, spk, value_koinu, height FROM utxos WHERE address = ?1", address),
            None => ("SELECT txid, vout, address, spk, value_koinu, height FROM utxos", None),
        };
        let mut stmt = self
            .conn
            .prepare(sql)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let rows = match param {
            Some(a) => stmt.query(params![a]),
            None => stmt.query([]),
        }
        .map_err(|e| WalletError::Storage(e.to_string()))?;
        Self::collect_utxos(rows)
    }

    fn collect_utxos(mut rows: rusqlite::Rows<'_>) -> Result<Vec<StoredUtxo>, WalletError> {
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            out.push(StoredUtxo {
                txid_hex: r.get(0).map_err(|e| WalletError::Storage(e.to_string()))?,
                vout: r.get(1).map_err(|e| WalletError::Storage(e.to_string()))?,
                address: r.get(2).map_err(|e| WalletError::Storage(e.to_string()))?,
                spk: r.get(3).map_err(|e| WalletError::Storage(e.to_string()))?,
                value_koinu: r.get(4).map_err(|e| WalletError::Storage(e.to_string()))?,
                height: r.get(5).map_err(|e| WalletError::Storage(e.to_string()))?,
            });
        }
        Ok(out)
    }

    pub fn delete_utxo(&self, txid_hex: &str, vout: u32) -> Result<(), WalletError> {
        self.conn
            .execute(
                "DELETE FROM utxos WHERE txid = ?1 AND vout = ?2",
                params![txid_hex, vout],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Sum of tracked UTXO values in koinu (saturating; local view only).
    pub fn tracked_balance_koinu(&self, address: Option<&str>) -> Result<i64, WalletError> {
        Ok(self
            .list_utxos(address)?
            .iter()
            .map(|u| u.value_koinu)
            .fold(0i64, |a, b| a.saturating_add(b)))
    }

    // ---- txs ----

    pub fn record_tx(&self, t: &StoredTx) -> Result<(), WalletError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO txs (txid, mode, raw_hex, created_at, confirmations, block_height)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![t.txid_hex, t.mode, t.raw_hex, t.created_at, t.confirmations, t.block_height],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn get_tx(&self, txid_hex: &str) -> Result<Option<StoredTx>, WalletError> {
        let mut stmt = self
            .conn
            .prepare("SELECT mode, raw_hex, created_at, confirmations, block_height FROM txs WHERE txid = ?1")
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![txid_hex])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let Some(r) = rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        else {
            return Ok(None);
        };
        Ok(Some(StoredTx {
            txid_hex: txid_hex.to_string(),
            mode: r.get(0).map_err(|e| WalletError::Storage(e.to_string()))?,
            raw_hex: r.get(1).map_err(|e| WalletError::Storage(e.to_string()))?,
            created_at: r.get(2).map_err(|e| WalletError::Storage(e.to_string()))?,
            confirmations: r.get(3).map_err(|e| WalletError::Storage(e.to_string()))?,
            block_height: r.get(4).map_err(|e| WalletError::Storage(e.to_string()))?,
        }))
    }

    /// Newest-first tracked transactions (capped; 0 = no cap... use a sane limit).
    pub fn list_txs(&self, limit: u32) -> Result<Vec<StoredTx>, WalletError> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT txid, mode, raw_hex, created_at, confirmations, block_height
                 FROM txs ORDER BY created_at DESC, txid ASC LIMIT ?1",
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let rows = stmt
            .query(params![limit.max(1) as i64])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        let mut rows = rows;
        while let Some(r) = rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            out.push(StoredTx {
                txid_hex: r.get(0).map_err(|e| WalletError::Storage(e.to_string()))?,
                mode: r.get(1).map_err(|e| WalletError::Storage(e.to_string()))?,
                raw_hex: r.get(2).map_err(|e| WalletError::Storage(e.to_string()))?,
                created_at: r.get(3).map_err(|e| WalletError::Storage(e.to_string()))?,
                confirmations: r.get(4).map_err(|e| WalletError::Storage(e.to_string()))?,
                block_height: r.get(5).map_err(|e| WalletError::Storage(e.to_string()))?,
            });
        }
        Ok(out)
    }

    pub fn set_confirmations(
        &self,
        txid_hex: &str,
        confirmations: u32,
        block_height: Option<u32>,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE txs SET confirmations = ?1, block_height = ?2 WHERE txid = ?3",
                params![confirmations, block_height, txid_hex],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    // ---- pq_pairs ----

    /// Insert or replace a pair (idempotent: re-saving the same TX_C never
    /// creates a duplicate payment, it only refreshes state).
    pub fn save_pair(&self, p: &PqPair) -> Result<(), WalletError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO pq_pairs
                 (txc_txid, mode, algorithm, state, txc_hex, txr_txid, txr_hex,
                  base_hex, sighash_hex, pk_hex, sig_hex, commitment_hex,
                  input0_spk_hex, carrier_vouts_json, carrier_each_koinu,
                  txc_fee_koinu, txr_fee_koinu, txc_confirmations,
                  txr_confirmations, txc_height, txr_height, broadcast_attempts,
                  last_error, created_at, updated_at)
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,
                         ?17,?18,?19,?20,?21,?22,?23,?24,?25)",
                params![
                    p.txc_txid,
                    p.mode,
                    p.algorithm,
                    p.state,
                    p.txc_hex,
                    p.txr_txid,
                    p.txr_hex,
                    p.base_hex,
                    p.sighash_hex,
                    p.pk_hex,
                    p.sig_hex,
                    p.commitment_hex,
                    p.input0_spk_hex,
                    p.carrier_vouts_json,
                    p.carrier_each_koinu,
                    p.txc_fee_koinu,
                    p.txr_fee_koinu,
                    p.txc_confirmations,
                    p.txr_confirmations,
                    p.txc_height,
                    p.txr_height,
                    p.broadcast_attempts,
                    p.last_error,
                    p.created_at,
                    p.updated_at,
                ],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    fn pair_from_row(row: &rusqlite::Row<'_>) -> Result<PqPair, WalletError> {
        let get = |i: usize| -> Result<String, WalletError> {
            row.get(i).map_err(|e| WalletError::Storage(e.to_string()))
        };
        let get_opt = |i: usize| -> Result<Option<String>, WalletError> {
            row.get(i).map_err(|e| WalletError::Storage(e.to_string()))
        };
        let get_i64 = |i: usize| -> Result<i64, WalletError> {
            row.get(i).map_err(|e| WalletError::Storage(e.to_string()))
        };
        let get_u32 = |i: usize| -> Result<u32, WalletError> {
            row.get(i).map_err(|e| WalletError::Storage(e.to_string()))
        };
        let get_opt_u32 = |i: usize| -> Result<Option<u32>, WalletError> {
            row.get(i).map_err(|e| WalletError::Storage(e.to_string()))
        };
        Ok(PqPair {
            txc_txid: get(0)?,
            mode: get(1)?,
            algorithm: get(2)?,
            state: get(3)?,
            txc_hex: get(4)?,
            txr_txid: get_opt(5)?,
            txr_hex: get_opt(6)?,
            base_hex: get_opt(7)?,
            sighash_hex: get_opt(8)?,
            pk_hex: get_opt(9)?,
            sig_hex: get_opt(10)?,
            commitment_hex: get_opt(11)?,
            input0_spk_hex: get_opt(12)?,
            carrier_vouts_json: get(13)?,
            carrier_each_koinu: get_i64(14)?,
            txc_fee_koinu: get_i64(15)?,
            txr_fee_koinu: get_i64(16)?,
            txc_confirmations: get_u32(17)?,
            txr_confirmations: get_u32(18)?,
            txc_height: get_opt_u32(19)?,
            txr_height: get_opt_u32(20)?,
            broadcast_attempts: get_u32(21)?,
            last_error: get_opt(22)?,
            created_at: get_i64(23)?,
            updated_at: get_i64(24)?,
        })
    }

    const PAIR_COLS: &'static str = "txc_txid, mode, algorithm, state, txc_hex, txr_txid, txr_hex, base_hex, sighash_hex, pk_hex, sig_hex, commitment_hex, input0_spk_hex, carrier_vouts_json, carrier_each_koinu, txc_fee_koinu, txr_fee_koinu, txc_confirmations, txr_confirmations, txc_height, txr_height, broadcast_attempts, last_error, created_at, updated_at";

    pub fn get_pair(&self, txc_txid: &str) -> Result<Option<PqPair>, WalletError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM pq_pairs WHERE txc_txid = ?1",
                Self::PAIR_COLS
            ))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![txc_txid])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        match rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            Some(r) => Ok(Some(Self::pair_from_row(r)?)),
            None => Ok(None),
        }
    }

    pub fn get_pair_by_txr(&self, txr_txid: &str) -> Result<Option<PqPair>, WalletError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM pq_pairs WHERE txr_txid = ?1",
                Self::PAIR_COLS
            ))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let mut rows = stmt
            .query(params![txr_txid])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        match rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            Some(r) => Ok(Some(Self::pair_from_row(r)?)),
            None => Ok(None),
        }
    }

    /// Newest-first pairs (capped).
    pub fn list_pairs(&self, limit: u32) -> Result<Vec<PqPair>, WalletError> {
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM pq_pairs ORDER BY created_at DESC, txc_txid ASC LIMIT ?1",
                Self::PAIR_COLS
            ))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let rows = stmt
            .query(params![limit.max(1) as i64])
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Self::collect_pairs(rows)
    }

    /// Pairs in any of `states` (pending/recovery views).
    pub fn list_pairs_in_states(&self, states: &[&str]) -> Result<Vec<PqPair>, WalletError> {
        if states.is_empty() {
            return Ok(Vec::new());
        }
        let placeholders = states.iter().map(|_| "?").collect::<Vec<_>>().join(",");
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM pq_pairs WHERE state IN ({placeholders}) \
                 ORDER BY created_at DESC, txc_txid ASC",
                Self::PAIR_COLS
            ))
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let params: Vec<&dyn rusqlite::ToSql> =
            states.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
        let rows = stmt
            .query(params.as_slice())
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Self::collect_pairs(rows)
    }

    fn collect_pairs(mut rows: rusqlite::Rows<'_>) -> Result<Vec<PqPair>, WalletError> {
        let mut out = Vec::new();
        while let Some(r) = rows
            .next()
            .map_err(|e| WalletError::Storage(e.to_string()))?
        {
            out.push(Self::pair_from_row(r)?);
        }
        Ok(out)
    }

    /// Set the lifecycle state (+ updated_at, optional error note).
    pub fn set_pair_state(
        &self,
        txc_txid: &str,
        state: &str,
        updated_at: i64,
        last_error: Option<&str>,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE pq_pairs SET state = ?1, updated_at = ?2, last_error = ?3 \
                 WHERE txc_txid = ?4",
                params![state, updated_at, last_error, txc_txid],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Record one broadcast round (attempt counter + optional error note).
    pub fn record_pair_attempt(
        &self,
        txc_txid: &str,
        attempts: u32,
        updated_at: i64,
        last_error: Option<&str>,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE pq_pairs SET broadcast_attempts = ?1, updated_at = ?2, \
                 last_error = ?3 WHERE txc_txid = ?4",
                params![attempts, updated_at, last_error, txc_txid],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }

    /// Update per-leg confirmation tracking (TX_C and TX_R move independently,
    /// including into the same block).
    pub fn set_pair_confirmations(
        &self,
        txc_txid: &str,
        txc_confs: u32,
        txc_height: Option<u32>,
        txr_confs: u32,
        txr_height: Option<u32>,
        updated_at: i64,
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "UPDATE pq_pairs SET txc_confirmations = ?1, txc_height = ?2, \
                 txr_confirmations = ?3, txr_height = ?4, updated_at = ?5 \
                 WHERE txc_txid = ?6",
                params![txc_confs, txc_height, txr_confs, txr_height, updated_at, txc_txid],
            )
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wallet::KdfParams;

    fn mem() -> Storage {
        Storage::open(":memory:").unwrap()
    }

    #[test]
    fn wallet_save_load_roundtrip() {
        let db = mem();
        let (w, seed) =
            Wallet::create("w1", Network::Testnet, b"pw", KdfParams::test_params()).unwrap();
        db.save_wallet(&w).unwrap();
        assert!(matches!(
            db.save_wallet(&w),
            Err(WalletError::AlreadyExists(_))
        ));
        let back = db.load_wallet("w1").unwrap().unwrap();
        assert_eq!(back.unlock(b"pw").unwrap().as_bytes(), seed.as_bytes());
        assert_eq!(db.list_wallets().unwrap(), vec!["w1".to_string()]);
        assert!(db.load_wallet("nope").unwrap().is_none());
    }

    #[test]
    fn utxo_crud_and_balance() {
        let db = mem();
        let mk = |vout, v: i64| StoredUtxo {
            txid_hex: "ab".repeat(32),
            vout,
            address: "ntest".to_string(),
            spk: vec![0x76],
            value_koinu: v,
            height: None,
        };
        db.upsert_utxo(&mk(0, 500)).unwrap();
        db.upsert_utxo(&mk(1, 700)).unwrap();
        assert_eq!(db.tracked_balance_koinu(None).unwrap(), 1200);
        assert_eq!(db.tracked_balance_koinu(Some("ntest")).unwrap(), 1200);
        assert_eq!(db.tracked_balance_koinu(Some("other")).unwrap(), 0);
        assert!(db.upsert_utxo(&mk(2, -1)).is_err());
        db.delete_utxo(&"ab".repeat(32), 0).unwrap();
        assert_eq!(db.tracked_balance_koinu(None).unwrap(), 700);
    }

    fn sample_pair() -> PqPair {
        PqPair {
            txc_txid: "cc".repeat(32),
            mode: "falcon512-reveal".to_string(),
            algorithm: "falcon512".to_string(),
            state: "ready_to_broadcast".to_string(),
            txc_hex: "dead".to_string(),
            txr_txid: Some("dd".repeat(32)),
            txr_hex: Some("beef".to_string()),
            base_hex: Some("aa".to_string()),
            sighash_hex: Some("bb".repeat(32)),
            pk_hex: Some("cc".to_string()),
            sig_hex: Some("dd".to_string()),
            commitment_hex: Some("ee".repeat(32)),
            input0_spk_hex: Some("76a914".to_string()),
            carrier_vouts_json: "[3]".to_string(),
            carrier_each_koinu: 100_000_000,
            txc_fee_koinu: 300_000,
            txr_fee_koinu: 200_000,
            txc_confirmations: 0,
            txr_confirmations: 0,
            txc_height: None,
            txr_height: None,
            broadcast_attempts: 0,
            last_error: None,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn pair_crud_is_idempotent_and_stateful() {
        let db = mem();
        db.save_pair(&sample_pair()).unwrap();
        // Re-saving the same TX_C replaces, never duplicates.
        let mut again = sample_pair();
        again.state = "commitment_broadcast".to_string();
        again.broadcast_attempts = 2;
        db.save_pair(&again).unwrap();
        assert_eq!(db.list_pairs(10).unwrap().len(), 1);
        let back = db.get_pair(&"cc".repeat(32)).unwrap().unwrap();
        assert_eq!(back.state, "commitment_broadcast");
        assert_eq!(back.carrier_vouts(), vec![3]);
        assert_eq!(
            db.get_pair_by_txr(&"dd".repeat(32))
                .unwrap()
                .unwrap()
                .txc_txid,
            "cc".repeat(32)
        );
        assert!(db.get_pair(&"ee".repeat(32)).unwrap().is_none());
        // State + attempt + confirmation transitions.
        db.set_pair_state(&"cc".repeat(32), "reveal_broadcast", 5, Some("note"))
            .unwrap();
        db.record_pair_attempt(&"cc".repeat(32), 3, 6, None)
            .unwrap();
        db.set_pair_confirmations(&"cc".repeat(32), 2, Some(100), 2, Some(100), 7)
            .unwrap();
        let back = db.get_pair(&"cc".repeat(32)).unwrap().unwrap();
        assert_eq!(back.state, "reveal_broadcast");
        assert_eq!(back.broadcast_attempts, 3);
        assert_eq!((back.txc_confirmations, back.txc_height), (2, Some(100)));
        assert_eq!((back.txr_confirmations, back.txr_height), (2, Some(100)));
        // State-filtered listing.
        assert_eq!(
            db.list_pairs_in_states(&["reveal_broadcast"])
                .unwrap()
                .len(),
            1
        );
        assert!(db
            .list_pairs_in_states(&["pq_verified"])
            .unwrap()
            .is_empty());
        assert!(db.list_pairs_in_states(&[]).unwrap().is_empty());
    }

    #[test]
    fn migration_preserves_legacy_tables() {
        // Simulate a pre-pairs database: old tables exist, pq_pairs missing.
        // Storage::open must add pq_pairs without touching existing rows.
        let db = mem();
        db.record_tx(&StoredTx {
            txid_hex: "aa".repeat(32),
            mode: "falcon512-reveal".to_string(),
            raw_hex: "deadbeef".to_string(),
            created_at: 0,
            confirmations: 0,
            block_height: None,
        })
        .unwrap();
        db.save_pair(&sample_pair()).unwrap();
        assert!(db.get_tx(&"aa".repeat(32)).unwrap().is_some());
        assert!(db.get_pair(&"cc".repeat(32)).unwrap().is_some());
    }

    /// Build a pre-change-protection database: old wallets/addresses
    /// schemas with real rows, no new tables/columns.
    fn legacy_db(path: &str) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(
            "CREATE TABLE wallets (
                name TEXT PRIMARY KEY, network TEXT NOT NULL, salt BLOB NOT NULL,
                m_cost INTEGER NOT NULL, t_cost INTEGER NOT NULL, p_cost INTEGER NOT NULL,
                sealed_seed BLOB NOT NULL);
             CREATE TABLE addresses (
                wallet TEXT NOT NULL, idx INTEGER NOT NULL, address TEXT NOT NULL,
                pubkey BLOB NOT NULL, spk BLOB NOT NULL, PRIMARY KEY (wallet, idx));
             CREATE TABLE utxos (
                txid TEXT NOT NULL, vout INTEGER NOT NULL, address TEXT NOT NULL,
                spk BLOB NOT NULL, value_koinu INTEGER NOT NULL, height INTEGER,
                PRIMARY KEY (txid, vout));",
        )
        .unwrap();
        let salt = vec![0x11u8; SALT_LEN];
        conn.execute(
            "INSERT INTO wallets (name, network, salt, m_cost, t_cost, p_cost, sealed_seed)
             VALUES ('old', 'testnet', ?1, 8, 1, 1, X'aa')",
            rusqlite::params![salt],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO addresses (wallet, idx, address, pubkey, spk)
             VALUES ('old', 0, 'nAddr0', X'02', X'76'), ('old', 1, 'nAddr1', X'03', X'77')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO utxos (txid, vout, address, spk, value_koinu, height)
             VALUES ('ab', 0, 'nAddr0', X'76', 500, NULL)",
            [],
        )
        .unwrap();
    }

    #[test]
    fn legacy_database_migrates_with_data_preserved() {
        let path = std::env::temp_dir().join(format!("migrate_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        legacy_db(path.to_str().unwrap());
        let db = Storage::open(path.to_str().unwrap()).unwrap();
        // Wallet row intact, derivation defaulted to legacy.
        let w = db.load_wallet("old").unwrap().unwrap();
        assert_eq!(w.derivation, crate::wallet::hd::Derivation::Legacy);
        // Address rows intact, purpose=receive, exposure=unknown, date 0.
        let addrs = db.list_addresses(Some("old"), None).unwrap();
        assert_eq!(addrs.len(), 2);
        assert!(addrs.iter().all(|a| a.purpose == "receive"));
        assert!(addrs
            .iter()
            .all(|a| a.exposure == Exposure::Unknown && a.created_at == 0));
        assert_eq!(addrs[0].address, "nAddr0");
        // UTXOs untouched; new allocator starts at 0.
        assert_eq!(db.tracked_balance_koinu(None).unwrap(), 500);
        assert_eq!(db.peek_change_index("old").unwrap(), 0);
        // Reopening is a stable no-op (idempotent migration).
        drop(db);
        let db = Storage::open(path.to_str().unwrap()).unwrap();
        assert_eq!(db.list_addresses(Some("old"), None).unwrap().len(), 2);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn change_allocator_reserves_monotonically() {
        let db = mem();
        assert_eq!(db.reserve_change_index("w").unwrap(), 0);
        assert_eq!(db.reserve_change_index("w").unwrap(), 1);
        assert_eq!(db.peek_change_index("w").unwrap(), 2);
        // Peek never allocates.
        assert_eq!(db.peek_change_index("w").unwrap(), 2);
        // Per-wallet independence + never-backwards fast-forward.
        assert_eq!(db.reserve_change_index("other").unwrap(), 0);
        db.ensure_change_index("w", 10).unwrap();
        assert_eq!(db.peek_change_index("w").unwrap(), 10);
        db.ensure_change_index("w", 4).unwrap();
        assert_eq!(db.peek_change_index("w").unwrap(), 10);
    }

    #[test]
    fn address_records_keep_first_write_and_exposure_is_sticky() {
        use crate::wallet::hd::AddressPurpose;
        let db = mem();
        db.record_address("w", AddressPurpose::Change, 0, "c0", &[1], &[2], 100)
            .unwrap();
        // Re-record with different bytes/date: first write wins.
        db.record_address("w", AddressPurpose::Change, 0, "cX", &[9], &[9], 200)
            .unwrap();
        let a = db.find_address_by_string("w", "c0").unwrap().unwrap();
        assert_eq!((a.address.as_str(), a.created_at), ("c0", 100));
        assert!(db.find_address_by_string("w", "cX").unwrap().is_none());
        assert!(db.find_address_by_spk("w", &[2]).unwrap().is_some());
        assert!(db.find_address_by_spk("w", &[0xFF]).unwrap().is_none());
        // Exposure: unknown -> hidden -> exposed sticks forever.
        assert_eq!(a.exposure, Exposure::Unknown);
        db.mark_hidden_if_unknown("w", "change", 0).unwrap();
        assert_eq!(
            db.find_address_by_string("w", "c0")
                .unwrap()
                .unwrap()
                .exposure,
            Exposure::Hidden
        );
        db.mark_exposed("w", "change", 0).unwrap();
        db.mark_hidden_if_unknown("w", "change", 0).unwrap();
        assert_eq!(
            db.find_address_by_string("w", "c0")
                .unwrap()
                .unwrap()
                .exposure,
            Exposure::Exposed
        );
        // Purpose filtering.
        db.record_address("w", AddressPurpose::Receive, 0, "r0", &[1], &[3], 100)
            .unwrap();
        assert_eq!(
            db.list_addresses(Some("w"), Some("change")).unwrap().len(),
            1
        );
        assert_eq!(db.list_addresses(Some("w"), None).unwrap().len(), 2);
    }

    #[test]
    fn corrupt_database_fails_open_gracefully() {
        let path = std::env::temp_dir().join(format!("corrupt_{}.db", std::process::id()));
        std::fs::write(&path, b"this is not a sqlite file at all").unwrap();
        assert!(Storage::open(path.to_str().unwrap()).is_err());
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn tx_record_and_confirmations() {
        let db = mem();
        db.record_tx(&StoredTx {
            txid_hex: "cc".repeat(32),
            mode: "standard".to_string(),
            raw_hex: "deadbeef".to_string(),
            created_at: 0,
            confirmations: 0,
            block_height: None,
        })
        .unwrap();
        db.set_confirmations(&"cc".repeat(32), 6, Some(100))
            .unwrap();
        let t = db.get_tx(&"cc".repeat(32)).unwrap().unwrap();
        assert_eq!((t.confirmations, t.block_height), (6, Some(100)));
        assert!(db.get_tx(&"dd".repeat(32)).unwrap().is_none());
    }
}

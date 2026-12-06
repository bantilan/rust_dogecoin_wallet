//! SQLite persistence (rusqlite, bundled) + encrypted backup export/import.
//!
//! Schema (created by [`Storage::open`]):
//! - `wallets(name PK, network, salt, m_cost, t_cost, p_cost, sealed_seed)`
//! - `addresses(wallet, idx, address, pubkey, spk)` — public data only.
//! - `utxos(txid, vout, address, spk, value_koinu, height)` — koinu integers.
//! - `txs(txid PK, mode, raw_hex, created_at, confirmations, block_height)`
//!
//! No secret is ever stored in cleartext: seeds stay AEAD-sealed blobs and
//! passwords never touch the database.

pub mod backup;

use rusqlite::{params, Connection};

use crate::config::Network;
use crate::wallet::{KdfParams, Wallet, WalletError, SALT_LEN};

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS wallets (
    name        TEXT PRIMARY KEY,
    network     TEXT NOT NULL,
    salt        BLOB NOT NULL,
    m_cost      INTEGER NOT NULL,
    t_cost      INTEGER NOT NULL,
    p_cost      INTEGER NOT NULL,
    sealed_seed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS addresses (
    wallet  TEXT NOT NULL,
    idx     INTEGER NOT NULL,
    address TEXT NOT NULL,
    pubkey  BLOB NOT NULL,
    spk     BLOB NOT NULL,
    PRIMARY KEY (wallet, idx)
);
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

pub struct Storage {
    conn: Connection,
}

impl Storage {
    /// Open (creating parent tables) a SQLite database. `:memory:` for tests.
    pub fn open(path: &str) -> Result<Self, WalletError> {
        let conn = Connection::open(path).map_err(|e| WalletError::Storage(e.to_string()))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(Self { conn })
    }

    // ---- wallets ----

    pub fn save_wallet(&self, w: &Wallet) -> Result<(), WalletError> {
        if self.load_wallet(&w.name)?.is_some() {
            return Err(WalletError::AlreadyExists(w.name.clone()));
        }
        self.conn
            .execute(
                "INSERT INTO wallets (name, network, salt, m_cost, t_cost, p_cost, sealed_seed)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    w.name,
                    network_name(w.network),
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
            .prepare("SELECT network, salt, m_cost, t_cost, p_cost, sealed_seed FROM wallets WHERE name = ?1")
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
        let salt_vec: Vec<u8> = row
            .get(1)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        let salt: [u8; SALT_LEN] = salt_vec
            .try_into()
            .map_err(|_| WalletError::Storage("wallet salt has wrong length".to_string()))?;
        let (m, t, p): (u32, u32, u32) = (
            row.get(2)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            row.get(3)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
            row.get(4)
                .map_err(|e| WalletError::Storage(e.to_string()))?,
        );
        let sealed_seed: Vec<u8> = row
            .get(5)
            .map_err(|e| WalletError::Storage(e.to_string()))?;
        Ok(Some(Wallet {
            name: name.to_string(),
            network: parse_network(&net)?,
            salt,
            kdf: KdfParams::new(m, t, p)?,
            sealed_seed,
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

    pub fn record_address(
        &self,
        wallet: &str,
        idx: u32,
        address: &str,
        pubkey: &[u8],
        spk: &[u8],
    ) -> Result<(), WalletError> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO addresses (wallet, idx, address, pubkey, spk) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![wallet, idx, address, pubkey, spk],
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

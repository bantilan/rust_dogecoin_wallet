//! Wallet configuration: testnet default, mainnet explicit opt-in.
//!
//! Safety contract (from synthesis ref):
//! - Every path defaults to testnet3 (port 44556, magic fcc1b7dc, addr 0x71).
//! - Mainnet requires BOTH `mainnet_explicit = true` in config AND an
//!   explicit CLI/env opt-in, never a default.
//! - Money is always integer koinu; fee floors are enforced in-code.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    /// Testnet3 (default): port 44556, magic fcc1b7dc, P2PKH prefix 0x71.
    #[default]
    Testnet,
    /// Regtest (local): port 18332, magic fabfb5da, prefix 0x6f.
    Regtest,
    /// Mainnet (explicit opt-in only): port 22556, magic c0c0c0c0, 0x1e.
    Mainnet,
}

impl Network {
    pub fn default_port(self) -> u16 {
        match self {
            Network::Testnet => 44556,
            Network::Regtest => 18332,
            Network::Mainnet => 22556,
        }
    }

    pub fn magic(self) -> [u8; 4] {
        match self {
            Network::Testnet => [0xfc, 0xc1, 0xb7, 0xdc],
            Network::Regtest => [0xfa, 0xbf, 0xb5, 0xda],
            Network::Mainnet => [0xc0, 0xc0, 0xc0, 0xc0],
        }
    }

    /// BIP44 coin type: testnet/regtest 1, mainnet 3 (per bip44.h).
    pub fn bip44_coin_type(self) -> u32 {
        match self {
            Network::Mainnet => 3,
            _ => 1,
        }
    }

    pub fn p2pkh_prefix(self) -> u8 {
        match self {
            Network::Mainnet => 0x1e,
            Network::Testnet => 0x71,
            Network::Regtest => 0x6f,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    #[serde(default)]
    pub network: Network,
    /// Must be true for mainnet to be usable at all.
    #[serde(default)]
    pub mainnet_explicit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_port")]
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WalletConfig {
    #[serde(default = "default_db_path")]
    pub db_path: String,
    /// All koinu values are integers. TX_C min 100000 koinu.
    #[serde(default = "default_tx_c_min")]
    pub tx_c_min_koinu: i64,
    /// TX_R fee floor per KB: 100000 koinu/KB.
    #[serde(default = "default_tx_r_per_kb")]
    pub tx_r_per_kb_koinu: i64,
    /// Each P2SH carrier output value (>= 1 DOGE).
    #[serde(default = "default_carrier")]
    pub carrier_output_koinu: i64,
    /// Fresh change address per transaction (default on). When off, sends
    /// with change require an explicit manual change address.
    #[serde(default = "default_true")]
    pub auto_change: bool,
    /// Wallet-side dust policy (koinu): change below this is added to the
    /// fee instead of creating an output — always disclosed, never silent.
    /// This is a local default, not a consensus rule; the network decides
    /// standardness at broadcast.
    #[serde(default = "default_dust")]
    pub dust_threshold_koinu: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    #[serde(default = "default_m_cost")]
    pub argon2_m_cost_kib: u32,
    #[serde(default = "default_t_cost")]
    pub argon2_t_cost: u32,
    #[serde(default = "default_p_cost")]
    pub argon2_p_cost: u32,
    /// Broadcasts always require explicit confirmation.
    #[serde(default = "default_true")]
    pub require_broadcast_confirm: bool,
    /// Master kill-switch for mainnet broadcast (tests must keep false).
    #[serde(default)]
    pub allow_mainnet_broadcast: bool,
    /// Hardening switch: disables the settings surface (settings view/update
    /// and backup export/import) over HTTP. Intended for hosted servers
    /// where whole-wallet export behind a login session is unwanted.
    /// Recovery is out-of-band: edit the config file and restart (the
    /// update endpoint itself is blocked while set). The nginx module can
    /// also force this via `dogecoin_pq_wallet_disable_settings on;`.
    #[serde(default)]
    pub disable_settings: bool,
    /// Opt-in to the legacy open surface: wallet list, tx list, benchmark
    /// and wallet creation without login. Default false (locked down):
    /// those endpoints require a session, and wallet creation is allowed
    /// anonymously only to bootstrap the very first wallet. The nginx
    /// module can also force this via
    /// `dogecoin_pq_wallet_public_endpoints on;`.
    #[serde(default)]
    pub public_endpoints: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqcConfig {
    #[serde(default = "default_pqc_algo")]
    pub default_algorithm: String,
    #[serde(default)]
    pub libdogecoin_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockchainConfig {
    /// Backend: "mock" (offline/dev default) | "core-rpc" | "electrum" | "third-party" | "p2p".
    #[serde(default = "default_backend")]
    pub backend: String,
    /// Dogecoin Core RPC endpoint (http, preferably loopback). Testnet default.
    #[serde(default = "default_rpc_url")]
    pub core_rpc_url: String,
    /// RPC username. The PASSWORD must come from env `DOGECOIN_RPC_PASSWORD`
    /// (never config, never logs).
    #[serde(default = "default_rpc_user")]
    pub core_rpc_user: String,
    /// Optional third-party REST base URL (explicit opt-in only).
    #[serde(default)]
    pub third_party_url: Option<String>,
    /// Electrum server for indexed address lookup (and the "electrum"
    /// backend). `ssl://host:port` anywhere, or `tcp://` loopback only.
    /// No default: the operator picks a server matching their network.
    #[serde(default)]
    pub electrum_url: Option<String>,
    /// Dogechain base URL for the external PQ cross-check only (local
    /// verification never depends on it). Default: https://dogechain.com.
    #[serde(default)]
    pub dogechain_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    #[serde(default)]
    pub network: NetworkConfig,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub wallet: WalletConfig,
    #[serde(default)]
    pub security: SecurityConfig,
    #[serde(default)]
    pub pqc: PqcConfig,
    #[serde(default)]
    pub blockchain: BlockchainConfig,
}

fn default_bind() -> String {
    "127.0.0.1".to_string()
}
fn default_port() -> u16 {
    8080
}
fn default_db_path() -> String {
    "wallet.db".to_string()
}
fn default_tx_c_min() -> i64 {
    100_000
}
fn default_tx_r_per_kb() -> i64 {
    100_000
}
fn default_carrier() -> i64 {
    100_000_000
}
fn default_dust() -> i64 {
    1_000_000
}
fn default_m_cost() -> u32 {
    19456
}
fn default_t_cost() -> u32 {
    2
}
fn default_p_cost() -> u32 {
    1
}
fn default_true() -> bool {
    true
}
fn default_pqc_algo() -> String {
    "falcon512".to_string()
}
fn default_backend() -> String {
    "mock".to_string()
}
fn default_rpc_url() -> String {
    "http://127.0.0.1:44555".to_string()
}
fn default_rpc_user() -> String {
    "dogecoinrpc".to_string()
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            network: Network::Testnet,
            mainnet_explicit: false,
        }
    }
}
impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind: default_bind(),
            port: default_port(),
        }
    }
}
impl Default for WalletConfig {
    fn default() -> Self {
        Self {
            db_path: default_db_path(),
            tx_c_min_koinu: default_tx_c_min(),
            tx_r_per_kb_koinu: default_tx_r_per_kb(),
            carrier_output_koinu: default_carrier(),
            auto_change: true,
            dust_threshold_koinu: default_dust(),
        }
    }
}
impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            argon2_m_cost_kib: default_m_cost(),
            argon2_t_cost: default_t_cost(),
            argon2_p_cost: default_p_cost(),
            require_broadcast_confirm: true,
            allow_mainnet_broadcast: false,
            disable_settings: false,
            public_endpoints: false,
        }
    }
}
impl Default for PqcConfig {
    fn default() -> Self {
        Self {
            default_algorithm: default_pqc_algo(),
            libdogecoin_dir: None,
        }
    }
}
impl Default for BlockchainConfig {
    fn default() -> Self {
        Self {
            backend: default_backend(),
            core_rpc_url: default_rpc_url(),
            core_rpc_user: default_rpc_user(),
            third_party_url: None,
            electrum_url: None,
            dogechain_url: None,
        }
    }
}

impl Config {
    /// Load from `config.toml` if present, else defaults (testnet).
    pub fn load(path: Option<&str>) -> Result<Self> {
        let path = path.unwrap_or("config.toml");
        if !Path::new(path).exists() {
            return Ok(Self::default());
        }
        let text = std::fs::read_to_string(path)?;
        let cfg: Self = toml::from_str(&text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Effective network after applying the explicit-mainnet gate.
    /// `mainnet_flag` is the CLI `--mainnet` opt-in.
    pub fn effective_network(&self, mainnet_flag: bool) -> Result<Network> {
        if self.network.network == Network::Mainnet || mainnet_flag {
            if !(self.network.mainnet_explicit && mainnet_flag) {
                bail!("mainnet requires BOTH mainnet_explicit=true in config AND --mainnet flag");
            }
            return Ok(Network::Mainnet);
        }
        Ok(self.network.network)
    }

    fn validate(&self) -> Result<()> {
        if self.network.network == Network::Mainnet && !self.network.mainnet_explicit {
            bail!("config selects mainnet without mainnet_explicit=true; refusing");
        }
        if self.wallet.tx_c_min_koinu < 100_000 {
            bail!("tx_c_min_koinu below consensus floor 100000");
        }
        if self.wallet.tx_r_per_kb_koinu < 100_000 {
            bail!("tx_r_per_kb_koinu below floor 100000/KB");
        }
        if self.wallet.dust_threshold_koinu < 0 {
            bail!("dust_threshold_koinu must not be negative");
        }
        // Loopback-only guard for Stage 1: never bind a key-holding wallet publicly.
        if self.server.bind != "127.0.0.1" && self.server.bind != "::1" {
            bail!("server.bind must be loopback (127.0.0.1 or ::1) in this experimental build");
        }
        Ok(())
    }
}

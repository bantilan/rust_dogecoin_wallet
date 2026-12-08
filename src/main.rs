//! rust-dogecoin-wallet — experimental Post-Quantum Dogecoin wallet.
//!
//! Testnet default; mainnet requires explicit opt-in (`--mainnet` + config).
//! Stage 3: Argon2id + AEAD wallet, SQLite storage, tx build/sign/verify,
//! carrier codec, chain providers, 8-status verification, real benchmarks.

// Staged construction: library-style API lands before its callers, so normal
// builds allow dead code. Test builds keep the lint. Drop this once all
// stages are wired.
#![cfg_attr(not(test), allow(dead_code))]

use rust_dogecoin_wallet::{
    api, benchmark, config, crypto, storage, transaction, verification, wallet,
};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::{Config, Network};

#[derive(Parser, Debug)]
#[command(
    name = "rust-dogecoin-wallet",
    version,
    about = "Experimental PQ Dogecoin wallet (testnet default)"
)]
struct Cli {
    /// Path to config.toml (defaults built in if absent).
    #[arg(long, global = true)]
    config: Option<String>,

    /// Explicit mainnet opt-in. Also requires mainnet_explicit=true in config.
    /// Never defaults on.
    #[arg(long, global = true)]
    mainnet: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Wallet operations (Argon2id + AEAD-encrypted seed at rest).
    Wallet {
        #[command(subcommand)]
        op: WalletOp,
    },
    /// Post-quantum key operations.
    Pq {
        #[command(subcommand)]
        op: PqOp,
    },
    /// Transaction operations (koinu integers; explicit broadcast confirm).
    Transaction {
        #[command(subcommand)]
        op: TxOp,
    },
    /// Benchmark PQ + ECDSA paths (real local timings; JSON/CSV export).
    Benchmark {
        /// Output format: table | json | csv.
        #[arg(long, default_value = "table")]
        format: String,
        /// Write JSON/CSV to a file instead of stdout.
        #[arg(long)]
        out: Option<String>,
    },
    /// Serve the HTTP API on 127.0.0.1:8080.
    Serve {
        /// Override bind port (bind stays loopback-only).
        #[arg(long)]
        port: Option<u16>,
    },
}

#[derive(Subcommand, Debug)]
enum WalletOp {
    /// Create a new wallet (Argon2id + AEAD-encrypted seed in SQLite).
    Create {
        /// Wallet name (default "default").
        #[arg(long, default_value = "default")]
        name: String,
        /// File holding the password (else env DOGECOIN_PQ_WALLET_PASSWORD).
        #[arg(long)]
        password_file: Option<String>,
        /// Address derivation: legacy (default) | bip44. Fixed at creation.
        #[arg(long, default_value = "legacy")]
        derivation: String,
    },
    /// Show tracked balance in koinu (local db view; SPV scan fills it).
    Balance {
        /// Address to query (else all tracked UTXOs).
        #[arg(long)]
        address: Option<String>,
    },
    /// Export an encrypted backup of all wallets to a JSON file.
    Export {
        /// Output JSON file.
        #[arg(long)]
        out: String,
        /// File holding the ENVELOPE password (else env DOGECOIN_PQ_BACKUP_PASSWORD).
        #[arg(long)]
        password_file: Option<String>,
    },
    /// Import an encrypted backup JSON file into the database.
    Import {
        /// Input JSON file.
        #[arg(long)]
        input: String,
        /// File holding the ENVELOPE password (else env DOGECOIN_PQ_BACKUP_PASSWORD).
        #[arg(long)]
        password_file: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum PqOp {
    /// Generate a PQ keypair: ecdsa | falcon512 | dilithium2 | raccoong44.
    Keygen {
        #[arg(long)]
        algorithm: String,
    },
}

#[derive(Subcommand, Debug)]
enum TxOp {
    /// Build (but never auto-broadcast) an unsigned transaction template.
    Prepare {
        /// Destination address.
        #[arg(long)]
        to: String,
        /// Amount in koinu (integer).
        #[arg(long)]
        amount_koinu: i64,
        /// Change address (required when inputs exceed amount+fee).
        #[arg(long)]
        change: Option<String>,
        /// Fee in koinu (default 100000 floor).
        #[arg(long, default_value_t = 100_000)]
        fee_koinu: i64,
    },
    /// Verify a commitment/reveal transaction offline (raw hex, no network).
    Verify {
        /// Raw TX_C hex.
        #[arg(long)]
        txc_hex: String,
        /// Raw TX_R hex (full-reveal check; needs --spk-hex + --carrier-total).
        #[arg(long)]
        txr_hex: Option<String>,
        /// PQ algorithm: falcon512 | dilithium2 | raccoong44.
        #[arg(long, default_value = "falcon512")]
        algorithm: String,
        /// Input-0 spent scriptPubKey hex (full-reveal sighash).
        #[arg(long)]
        spk_hex: Option<String>,
        /// Total TX_C carrier-output value in koinu (TX_BASE restore).
        #[arg(long, default_value_t = 0)]
        carrier_total_koinu: i64,
        /// PQ public key hex (commitment-only check).
        #[arg(long)]
        pk_hex: Option<String>,
        /// PQ signature hex (commitment-only check).
        #[arg(long)]
        sig_hex: Option<String>,
    },
}

/// Read a password from a file or an env var. Never logs the value.
/// Trailing CR/LF is trimmed (so `echo secret > file` works).
fn read_password(file: Option<&str>, env_name: &str) -> Result<Vec<u8>> {
    if let Some(path) = file {
        let raw = std::fs::read(path).with_context(|| format!("reading password file {path}"))?;
        let mut s = String::from_utf8(raw).context("password file is not UTF-8")?;
        while s.ends_with('\n') || s.ends_with('\r') {
            s.pop();
        }
        if s.is_empty() {
            anyhow::bail!("password file {path} is empty");
        }
        return Ok(s.into_bytes());
    }
    let v = std::env::var(env_name)
        .with_context(|| format!("no --password-file and env {env_name} unset"))?;
    if v.is_empty() {
        anyhow::bail!("env {env_name} is empty");
    }
    Ok(v.into_bytes())
}

fn kdf_from_config(cfg: &Config) -> Result<wallet::KdfParams> {
    wallet::KdfParams::new(
        cfg.security.argon2_m_cost_kib,
        cfg.security.argon2_t_cost,
        cfg.security.argon2_p_cost,
    )
    .map_err(|e| anyhow::anyhow!(e.to_string()))
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::from_default_env()
                .add_directive("rust_dogecoin_wallet=info".parse().unwrap()),
        )
        .init();

    let cli = Cli::parse();
    let cfg = Config::load(cli.config.as_deref())?;
    let network = cfg.effective_network(cli.mainnet)?;

    match cli.command {
        Command::Wallet { op } => match op {
            WalletOp::Create {
                name,
                password_file,
                derivation,
            } => {
                let password =
                    read_password(password_file.as_deref(), "DOGECOIN_PQ_WALLET_PASSWORD")?;
                let kdf = kdf_from_config(&cfg)?;
                let deriv = wallet::hd::Derivation::parse(&derivation)
                    .ok_or_else(|| anyhow::anyhow!("derivation must be legacy|bip44"))?;
                let (w, seed) =
                    wallet::Wallet::create_with_derivation(&name, network, &password, kdf, deriv)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let db = storage::Storage::open(&cfg.wallet.db_path)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                db.save_wallet(&w)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                // Record the first address (public data only).
                let addr = wallet::Wallet::address_at(&seed, network, 0)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                db.record_address(
                    &name,
                    rust_dogecoin_wallet::wallet::hd::AddressPurpose::Receive,
                    0,
                    &addr.address,
                    &addr.pubkey_compressed,
                    &addr.script_pubkey,
                    rust_dogecoin_wallet::storage::now_unix(),
                )
                .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                println!("network: {network:?} (testnet default)");
                println!("wallet '{name}' created (Argon2id + XChaCha20-Poly1305 seed).");
                println!("db: {}", cfg.wallet.db_path);
                println!("address[0]: {}", addr.address);
                println!("(seed never printed, never logged)");
            }
            WalletOp::Balance { address } => {
                let db = storage::Storage::open(&cfg.wallet.db_path)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let total = db
                    .tracked_balance_koinu(address.as_deref())
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                println!("network: {network:?}");
                match &address {
                    Some(a) => println!("tracked balance for {a}: {total} koinu"),
                    None => println!("tracked balance (all): {total} koinu"),
                }
                println!("(local db view; chain scans credit UTXOs here)");
            }
            WalletOp::Export { out, password_file } => {
                let password =
                    read_password(password_file.as_deref(), "DOGECOIN_PQ_BACKUP_PASSWORD")?;
                let db = storage::Storage::open(&cfg.wallet.db_path)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let mut wallets = Vec::new();
                for name in db
                    .list_wallets()
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
                {
                    let w = db
                        .load_wallet(&name)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?
                        .expect("listed wallet exists");
                    let next_change = db.peek_change_index(&w.name).ok();
                    wallets.push(storage::backup::BackupWallet {
                        name: w.name.clone(),
                        network: format!("{network:?}").to_lowercase(),
                        salt_hex: hex::encode(w.salt),
                        m_cost_kib: w.kdf.m_cost_kib,
                        t_cost: w.kdf.t_cost,
                        p_cost: w.kdf.p_cost,
                        sealed_seed_hex: hex::encode(&w.sealed_seed),
                        derivation: Some(w.derivation.name().to_string()),
                        next_change_idx: next_change,
                    });
                }
                let kdf = kdf_from_config(&cfg)?;
                let addresses = db
                    .list_addresses(None, None)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let pairs = db
                    .list_pairs(10000)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let json =
                    storage::backup::export_backup(&password, kdf, &wallets, &addresses, &pairs)
                        .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                std::fs::write(&out, &json).with_context(|| format!("writing {out}"))?;
                println!(
                    "exported {} wallet(s), {} address(es), {} pair(s) to {out} (encrypted envelope)",
                    wallets.len(),
                    addresses.len(),
                    pairs.len()
                );
            }
            WalletOp::Import {
                input,
                password_file,
            } => {
                let password =
                    read_password(password_file.as_deref(), "DOGECOIN_PQ_BACKUP_PASSWORD")?;
                let json =
                    std::fs::read_to_string(&input).with_context(|| format!("reading {input}"))?;
                let restored = storage::backup::import_backup(&password, &json)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let db = storage::Storage::open(&cfg.wallet.db_path)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let mut imported = 0;
                for b in &restored.wallets {
                    let salt: [u8; 16] = hex::decode(&b.salt_hex)
                        .ok()
                        .and_then(|v| v.try_into().ok())
                        .context("backup wallet salt corrupt")?;
                    let sealed_seed =
                        hex::decode(&b.sealed_seed_hex).context("backup seed corrupt")?;
                    let w = wallet::Wallet {
                        name: b.name.clone(),
                        network,
                        salt,
                        kdf: wallet::KdfParams::new(b.m_cost_kib, b.t_cost, b.p_cost)
                            .map_err(|e| anyhow::anyhow!(e.to_string()))?,
                        sealed_seed,
                        derivation: wallet::hd::Derivation::parse(
                            b.derivation.as_deref().unwrap_or("legacy"),
                        )
                        .unwrap_or(wallet::hd::Derivation::Legacy),
                    };
                    match db.save_wallet(&w) {
                        Ok(()) => imported += 1,
                        Err(wallet::WalletError::AlreadyExists(_)) => {
                            println!("skipped '{}' (already in db)", b.name);
                        }
                        Err(e) => return Err(anyhow::anyhow!(e.to_string())),
                    }
                    if let Some(next) = b.next_change_idx {
                        let _ = db.ensure_change_index(&b.name, next);
                    }
                }
                let mut addrs = 0u32;
                for a in &restored.addresses {
                    let Some(purpose) = wallet::hd::AddressPurpose::parse(&a.purpose) else {
                        continue;
                    };
                    if db
                        .record_address(
                            &a.wallet,
                            purpose,
                            a.idx,
                            &a.address,
                            &a.pubkey,
                            &a.spk,
                            a.created_at,
                        )
                        .is_ok()
                    {
                        addrs += 1;
                        if a.exposure == storage::Exposure::Exposed {
                            let _ = db.mark_exposed(&a.wallet, &a.purpose, a.idx);
                        }
                    }
                    if a.purpose == "change" {
                        let _ = db.ensure_change_index(&a.wallet, a.idx.saturating_add(1));
                    }
                }
                let mut pairs = 0u32;
                for pair in &restored.pairs {
                    if db.save_pair(pair).is_ok() {
                        pairs += 1;
                    }
                }
                println!(
                    "imported {imported}/{} wallet(s), {addrs} address(es), {pairs} pair(s) into {}",
                    restored.wallets.len(),
                    cfg.wallet.db_path
                );
            }
        },
        Command::Pq { op } => match op {
            PqOp::Keygen { algorithm } => {
                let backend = crypto::scheme_by_name(&algorithm).map_err(|_| {
                    anyhow::anyhow!(
                        "unknown --algorithm '{algorithm}' (want ecdsa|falcon512|dilithium2|raccoong44)"
                    )
                })?;
                if !backend.is_available() {
                    anyhow::bail!("{algorithm}: backend unavailable ({})", backend.backend());
                }
                let kp = backend.keygen()?;
                println!(
                    "algorithm: {} (backend {})",
                    backend.algorithm(),
                    backend.backend()
                );
                if let Some(tag) = backend.algorithm().commit_tag() {
                    println!(
                        "commit tag: {} carrier: {} ({} parts)",
                        hex::encode(tag),
                        hex::encode(backend.algorithm().carrier_tag8().unwrap()),
                        backend.algorithm().part_total().unwrap()
                    );
                }
                println!(
                    "pk_len: {} sk_len: {} sig_max: {}",
                    kp.pk.len(),
                    kp.sk.len(),
                    backend.signature_len_max()
                );
                let preview = hex::encode(&kp.pk[..kp.pk.len().min(32)]);
                println!("pk_prefix: {preview}… (full pk NOT printed; sk never printed)");
                println!("note: key held in memory only — encrypted storage lands with the wallet stage.");
            }
        },
        Command::Transaction { op } => match op {
            TxOp::Prepare {
                to,
                amount_koinu,
                change,
                fee_koinu,
            } => {
                use transaction::fees;
                if amount_koinu <= 0 {
                    anyhow::bail!("--amount-koinu must be positive (koinu integer)");
                }
                fees::check_tx_c_fee(fee_koinu, cfg.wallet.tx_c_min_koinu)?;
                let (version, hash) = wallet::decode_address(&to)
                    .map_err(|e| anyhow::anyhow!("bad --to address: {e}"))?;
                if version != network.p2pkh_prefix() {
                    anyhow::bail!(
                        "--to address is for prefix {version:#04x}, this network wants {:#04x}",
                        network.p2pkh_prefix()
                    );
                }
                let dest_spk = wallet::p2pkh_script(&hash);
                let db = storage::Storage::open(&cfg.wallet.db_path)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?;
                let candidates: Vec<transaction::utxo::Utxo> = db
                    .list_utxos(None)
                    .map_err(|e| anyhow::anyhow!(e.to_string()))?
                    .iter()
                    .map(Into::into)
                    .collect();
                if candidates.is_empty() {
                    anyhow::bail!(
                        "no tracked UTXOs in {} (fund the wallet first)",
                        cfg.wallet.db_path
                    );
                }
                let need = amount_koinu.saturating_add(fee_koinu);
                let sel = transaction::utxo::select_utxos(&candidates, need)?;
                let change_value = sel.change(need)?;
                let mut vout = vec![transaction::TxOut {
                    value_koinu: amount_koinu,
                    script_pubkey: dest_spk,
                }];
                if change_value > 0 {
                    let change_addr = change.as_deref().with_context(|| {
                        format!(
                            "inputs exceed amount+fee by {change_value} koinu; pass --change <address>"
                        )
                    })?;
                    let (cv, ch) = wallet::decode_address(change_addr)
                        .map_err(|e| anyhow::anyhow!("bad --change address: {e}"))?;
                    if cv != network.p2pkh_prefix() {
                        anyhow::bail!("--change address is for another network");
                    }
                    vout.push(transaction::TxOut {
                        value_koinu: change_value,
                        script_pubkey: wallet::p2pkh_script(&ch),
                    });
                }
                let vin: Vec<transaction::TxIn> = sel
                    .inputs
                    .iter()
                    .map(|u| transaction::TxIn::unsigned(u.txid_serial, u.vout))
                    .collect();
                let template = transaction::TxTemplate::new(vin, vout);
                println!("network: {network:?}");
                println!("inputs: {} ({} koinu)", sel.inputs.len(), sel.total_koinu);
                for u in &sel.inputs {
                    println!("  {}", u.outpoint());
                }
                println!(
                    "outputs: to={to} {amount_koinu} koinu, change={change_value}, fee={fee_koinu}"
                );
                println!("unsigned template ({} bytes):", template.serialized_len());
                println!("{}", hex::encode(template.serialize()));
                println!("NOT broadcast. Sign inputs, then broadcast only with explicit confirm.");
            }
            TxOp::Verify {
                txc_hex,
                txr_hex,
                algorithm,
                spk_hex,
                carrier_total_koinu,
                pk_hex,
                sig_hex,
            } => {
                let algo = crypto::Algorithm::parse(&algorithm)
                    .ok_or_else(|| anyhow::anyhow!("unknown --algorithm '{algorithm}'"))?;
                let txc_raw = hex::decode(txc_hex.trim()).context("bad --txc-hex")?;
                let txc = transaction::parse_legacy(&txc_raw).context("cannot parse TX_C")?;
                let report = match txr_hex {
                    Some(txr_hex) => {
                        let spk_hex = spk_hex
                            .context("full reveal needs --spk-hex (input-0 scriptPubKey)")?;
                        let spk = hex::decode(spk_hex.trim()).context("bad --spk-hex")?;
                        let txr_raw = hex::decode(txr_hex.trim()).context("bad --txr-hex")?;
                        let txr =
                            transaction::parse_legacy(&txr_raw).context("cannot parse TX_R")?;
                        verification::verify_full_reveal(
                            &txc,
                            &txr,
                            algo,
                            &spk,
                            carrier_total_koinu,
                        )
                    }
                    None => {
                        let (pk_hex, sig_hex) = match (pk_hex, sig_hex) {
                            (Some(p), Some(s)) => (p, s),
                            _ => anyhow::bail!("commitment check needs --pk-hex and --sig-hex (or pass --txr-hex for full reveal)"),
                        };
                        let pk = hex::decode(pk_hex.trim()).context("bad --pk-hex")?;
                        let sig = hex::decode(sig_hex.trim()).context("bad --sig-hex")?;
                        verification::verify_commitment_only(&txc, algo, &pk, &sig)
                    }
                };
                println!("network: {network:?}");
                println!("status: {} (code {})", report.status, report.status.code());
                println!("detail: {}", report.detail);
                if let Some(a) = report.algorithm {
                    println!("algorithm: {a}");
                }
                if let (Some(p), Some(s)) = (report.pk_len, report.sig_len) {
                    println!("pk_len: {p} sig_len: {s}");
                }
                if let Some(h) = report.sighash_hex {
                    println!("sighash32: {h}");
                }
                if !report.status.is_success() {
                    std::process::exit(1);
                }
            }
        },
        Command::Benchmark { format, out } => {
            let samples = benchmark::run_benchmark();
            match format.as_str() {
                "json" => {
                    let s = benchmark::to_json(&samples);
                    match out {
                        Some(path) => {
                            std::fs::write(&path, &s).with_context(|| format!("writing {path}"))?
                        }
                        None => println!("{s}"),
                    }
                }
                "csv" => {
                    let s = benchmark::to_csv(&samples);
                    match out {
                        Some(path) => {
                            std::fs::write(&path, &s).with_context(|| format!("writing {path}"))?
                        }
                        None => println!("{s}"),
                    }
                }
                _ => {
                    println!(
                        "{:<11} {:<28} {:>6} {:>10} {:>10}  note",
                        "algorithm", "op", "iters", "total_ms", "avg_us"
                    );
                    for b in &samples {
                        println!(
                            "{:<11} {:<28} {:>6} {:>10.3} {:>10.1}  {}",
                            b.algorithm,
                            b.op,
                            b.iters,
                            b.total_ms,
                            b.avg_us,
                            if b.available { "" } else { &b.note }
                        );
                    }
                }
            }
        }
        Command::Serve { port } => {
            let port = port.unwrap_or(cfg.server.port);
            let bind = cfg.server.bind.clone();
            let config_path = cli
                .config
                .clone()
                .unwrap_or_else(|| "config.toml".to_string());
            serve(bind, port, network, cfg, config_path)?;
        }
    }
    Ok(())
}

#[tokio::main]
async fn serve(
    bind: String,
    port: u16,
    network: Network,
    cfg: Config,
    config_path: String,
) -> Result<()> {
    api::serve(cfg, config_path, network, bind, port).await
}

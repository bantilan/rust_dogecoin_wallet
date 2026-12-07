//! HTTP API handlers: JSON in/out, session auth + CSRF on wallet scope.
//!
//! Security rules (enforced here, tested below):
//! - No secret is ever serialized: responses carry sizes, prefixes (≤32 hex
//!   chars of PUBLIC keys), fingerprints and digests — never seeds, secret
//!   keys, or passwords. Passwords arrive in login/create bodies and are
//!   dropped immediately after use.
//! - Mutating endpoints require [[Authed]] (session cookie + CSRF header).
//! - Money is integer koinu; fee floors enforced before any signing.
//! - Broadcasts need `confirm: true` AND the stored policy; mainnet additionally
//!   needs `allow_mainnet_broadcast` (tests keep it false).
//! - Blocking work (SQLite, crypto, chain I/O) runs in `spawn_blocking`.

use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::api::auth::{login_cookie, logout_cookie, now_unix, AuthSession, Authed};
use crate::api::{api_json, ApiError, ApiState, HONESTY, STAGE};
use crate::blockchain::{
    electrum::ElectrumProvider, BroadcastConfirm, BroadcastPolicy, ChainProvider, CoreRpcProvider,
    MockProvider, P2pProvider, ThirdPartyProvider,
};
use crate::carrier::{expected_parts, parse_part_scriptsig, reassemble, CARRIER_SPK};
use crate::crypto::commitment::{self, OPRETURN_PREFIX, OPRETURN_SCRIPT_LEN};
use crate::crypto::{Algorithm, ALL_ALGORITHMS};
use crate::storage::{Storage, StoredTx, StoredUtxo};
use crate::transaction::fees::{
    check_carrier_output, check_tx_c_fee, check_tx_r_fee, required_tx_r_fee,
};
use crate::transaction::sighash::{sighash32, SIGHASH_ALL};
use crate::transaction::utxo::{select_utxos, Selection, Utxo};
use crate::transaction::{parse_legacy, TxMode, TxOut, TxTemplate};
use crate::verification::{verify_commitment_only, verify_full_reveal, VerificationStatus};
use crate::wallet::{self, KdfParams, Wallet};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn open_db(state: &ApiState) -> Result<Storage, ApiError> {
    Storage::open(&state.db_path).map_err(|e| ApiError::internal(&e.to_string()))
}

fn kdf_from_state(state: &ApiState) -> Result<KdfParams, ApiError> {
    let cfg = state.config();
    KdfParams::new(
        cfg.security.argon2_m_cost_kib,
        cfg.security.argon2_t_cost,
        cfg.security.argon2_p_cost,
    )
    .map_err(|e| ApiError::internal(&e.to_string()))
}

fn rpc_password() -> Option<String> {
    std::env::var("DOGECOIN_RPC_PASSWORD")
        .ok()
        .filter(|v| !v.is_empty())
}

/// Scan derivation indices for the one whose P2PKH script matches `spk`.
fn find_owned_index(
    seed: &crate::crypto::SecretBytes,
    network: crate::config::Network,
    spk: &[u8],
) -> Option<u32> {
    for index in 0..64u32 {
        if let Ok(addr) = Wallet::address_at(seed, network, index) {
            if addr.script_pubkey == spk {
                return Some(index);
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Public: health / status / algorithms
// ---------------------------------------------------------------------------

pub async fn health() -> Response {
    api_json(
        StatusCode::OK,
        &serde_json::json!({"status": "ok", "service": "rust-dogecoin-wallet"}),
    )
}

pub async fn status(State(state): State<ApiState>) -> Response {
    let network = state.network;
    api_json(
        StatusCode::OK,
        &serde_json::json!({
            "network": format!("{network:?}").to_lowercase(),
            "stage": STAGE,
            "pqc": ["falcon512", "dilithium2", "raccoong44"],
            "backend": state.config().blockchain.backend,
            "honesty": HONESTY,
            "note": "experimental; testnet default; no auto-broadcast",
        }),
    )
}

#[derive(Serialize)]
struct AlgoInfo {
    name: String,
    backend: String,
    available: bool,
    pk_len: usize,
    sk_len: usize,
    sig_exact: Option<usize>,
    sig_max: usize,
    commit_tag: Option<String>,
    carrier_tag8: Option<String>,
    parts: Option<u8>,
    note: String,
}

fn algo_info(a: Algorithm) -> AlgoInfo {
    let s = crate::crypto::scheme(a);
    AlgoInfo {
        name: a.name().to_string(),
        backend: s.backend().to_string(),
        available: s.is_available(),
        pk_len: s.public_key_len(),
        sk_len: s.secret_key_len(),
        sig_exact: s.signature_len_exact(),
        sig_max: s.signature_len_max(),
        commit_tag: a.commit_tag().map(|t| hex::encode(t)),
        carrier_tag8: a
            .carrier_tag8()
            .map(|t| String::from_utf8_lossy(t).into_owned()),
        parts: a.part_total(),
        note: if s.is_available() {
            String::new()
        } else {
            "backend unavailable in this build (needs native libdogecoin)".to_string()
        },
    }
}

pub async fn algos() -> Response {
    let list: Vec<AlgoInfo> = ALL_ALGORITHMS.iter().map(|a| algo_info(*a)).collect();
    api_json(StatusCode::OK, &serde_json::json!({"algorithms": list}))
}

// ---------------------------------------------------------------------------
// Public: size / carrier / fee estimates per mode
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct EstimateReq {
    pub mode: String,
}

#[derive(Serialize)]
struct EstimateResp {
    mode: String,
    algorithm: Option<String>,
    available: bool,
    pk_len: Option<usize>,
    sk_len: Option<usize>,
    sig_min: Option<usize>,
    sig_max: Option<usize>,
    full_len_min: Option<usize>,
    full_len_max: Option<usize>,
    parts_min: u8,
    parts_max: u8,
    tx_c_fee_floor_koinu: i64,
    tx_r_fee_min_koinu: i64,
    tx_r_fee_max_koinu: i64,
    carrier_each_koinu: i64,
    carrier_total_min_koinu: i64,
    carrier_total_max_koinu: i64,
    warnings: Vec<String>,
    honesty: String,
}

/// Rough TX_R length for a FULL of `full_len` bytes over `parts` parts.
fn estimate_txr_len(full_len: usize, parts: u8) -> usize {
    // Per part: TAG8+HDR8 (16) + part data + redeem (6) + push opcodes (~8)
    // + outpoint (36) + sequence (4); plus tx overhead (~60).
    full_len + parts as usize * 70 + 60
}

fn estimate_for(mode: TxMode, state: &ApiState) -> EstimateResp {
    let cfg = state.config();
    let mut warnings = Vec::new();
    warnings.push(HONESTY.to_string());
    let (algo, pk_len, sk_len, sig_min, sig_max) = match mode.pq_algorithm() {
        None => (None, None, None, None, None),
        Some(a) => {
            let s = crate::crypto::scheme(a);
            if !s.is_available() {
                warnings.push(format!(
                    "{a} backend unavailable in this build (needs native libdogecoin); mode unusable"
                ));
            }
            let exact = s.signature_len_exact();
            (
                Some(a.name().to_string()),
                Some(s.public_key_len()),
                Some(s.secret_key_len()),
                Some(exact.unwrap_or_else(|| {
                    // Variable-length (Falcon): observed mainnet range lower bound.
                    if a == Algorithm::Falcon512 {
                        warnings.push(
                            "Falcon-512 signatures vary (~652-752 bytes); parts/fees are ranges"
                                .to_string(),
                        );
                        652
                    } else {
                        s.signature_len_max()
                    }
                })),
                Some(s.signature_len_max()),
            )
        }
    };
    let (full_min, full_max, p_min, p_max) = match (pk_len, sig_min, sig_max) {
        (Some(pk), Some(lo), Some(hi)) if mode.wants_reveal() => {
            let (fmin, fmax) = (pk + lo, pk + hi);
            (
                Some(fmin),
                Some(fmax),
                expected_parts(fmin),
                expected_parts(fmax),
            )
        }
        _ => (None, None, 0, 0),
    };
    if mode.wants_reveal() && mode.pq_algorithm() == Some(Algorithm::RaccoonG44) {
        warnings.push(format!(
            "Raccoon-G-44 reveal moves ~39KB over 24 carrier outputs (~{} koinu locked + fees)",
            24 * cfg.wallet.carrier_output_koinu
        ));
    }
    let per_kb = cfg.wallet.tx_r_per_kb_koinu;
    let (txr_min, txr_max) = match (full_min, full_max) {
        (Some(fmin), Some(fmax)) => (
            required_tx_r_fee(estimate_txr_len(fmin, p_min), per_kb),
            required_tx_r_fee(estimate_txr_len(fmax, p_max), per_kb),
        ),
        _ => (0, 0),
    };
    let each = cfg.wallet.carrier_output_koinu;
    EstimateResp {
        mode: mode.name().to_string(),
        algorithm: algo,
        available: mode.is_supported(),
        pk_len,
        sk_len,
        sig_min,
        sig_max,
        full_len_min: full_min,
        full_len_max: full_max,
        parts_min: p_min,
        parts_max: p_max,
        tx_c_fee_floor_koinu: cfg.wallet.tx_c_min_koinu,
        tx_r_fee_min_koinu: txr_min,
        tx_r_fee_max_koinu: txr_max,
        carrier_each_koinu: each,
        carrier_total_min_koinu: p_min as i64 * each,
        carrier_total_max_koinu: p_max as i64 * each,
        warnings,
        honesty: HONESTY.to_string(),
    }
}

pub async fn estimate(State(state): State<ApiState>, Json(req): Json<EstimateReq>) -> Response {
    match TxMode::parse(&req.mode) {
        Some(mode) => api_json(StatusCode::OK, &estimate_for(mode, &state)),
        None => api_json(
            StatusCode::BAD_REQUEST,
            &serde_json::json!({"error": format!("unknown mode '{}' (want standard|falcon512-commit|falcon512-reveal|dilithium2-commit|dilithium2-reveal|raccoong44-commit|raccoong44-reveal)", req.mode)}),
        ),
    }
}

// ---------------------------------------------------------------------------
// Auth: login / logout / status
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct LoginReq {
    pub wallet: String,
    pub password: String,
}

pub async fn login(
    State(state): State<ApiState>,
    Json(req): Json<LoginReq>,
) -> Result<Response, ApiError> {
    if req.wallet.is_empty() || req.password.is_empty() {
        return Err(ApiError::bad_request("wallet and password are required"));
    }
    if let Err(retry) = state.sessions.check_login_allowed(&req.wallet) {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            &format!("too many failures; retry in {retry}s"),
        ));
    }
    let db = open_db(&state)?;
    let record = db
        .load_wallet(&req.wallet)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let Some(record) = record else {
        state.sessions.record_login_failure(&req.wallet);
        return Err(ApiError::unauthorized("unknown wallet or wrong password"));
    };
    // Wrong password and corrupt record both surface as AuthFailed: no oracle.
    let seed = match record.unlock(req.password.as_bytes()) {
        Ok(seed) => seed,
        Err(_) => {
            state.sessions.record_login_failure(&req.wallet);
            return Err(ApiError::unauthorized("unknown wallet or wrong password"));
        }
    };
    state.sessions.record_login_success(&req.wallet);
    let session = state.sessions.create(&req.wallet, seed);
    let body = serde_json::json!({
        "ok": true,
        "wallet": session.wallet,
        "csrf_token": session.csrf,
    });
    let mut resp = api_json(StatusCode::OK, &body);
    resp.headers_mut().append(
        axum::http::header::SET_COOKIE,
        login_cookie(&session.id)
            .parse()
            .expect("cookie value is header-safe"),
    );
    Ok(resp)
}

pub async fn logout(State(state): State<ApiState>, headers: HeaderMap) -> Response {
    if let Ok(session) = AuthSession::require(&state, &headers) {
        state.sessions.destroy(&session.0.id);
    }
    let mut resp = api_json(StatusCode::OK, &serde_json::json!({"ok": true}));
    resp.headers_mut().append(
        axum::http::header::SET_COOKIE,
        logout_cookie()
            .parse()
            .expect("cookie value is header-safe"),
    );
    resp
}

pub async fn auth_status(
    State(state): State<ApiState>,
    headers: axum::http::HeaderMap,
) -> Response {
    let id = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .and_then(|cookie| {
            cookie.split(';').find_map(|pair| {
                pair.trim()
                    .strip_prefix(&format!("{}=", crate::api::auth::SESSION_COOKIE))
                    .map(|v| v.trim().trim_matches('"').to_string())
            })
        });
    match id.and_then(|id| state.sessions.get(&id)) {
        // Returning the CSRF token here is safe (same-origin read under the
        // session cookie) and lets the UI resume after a reload.
        Some(s) => api_json(
            StatusCode::OK,
            &serde_json::json!({"logged_in": true, "wallet": s.wallet, "csrf_token": s.csrf}),
        ),
        None => api_json(StatusCode::OK, &serde_json::json!({"logged_in": false})),
    }
}

// ---------------------------------------------------------------------------
// Wallets: create / list / balance / addresses
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct WalletCreateReq {
    pub name: String,
    pub password: String,
}

pub async fn wallet_create(
    State(state): State<ApiState>,
    Json(req): Json<WalletCreateReq>,
) -> Result<Response, ApiError> {
    if req.name.is_empty() || req.password.is_empty() {
        return Err(ApiError::bad_request("name and password are required"));
    }
    if req.name.len() > 64
        || !req
            .name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::bad_request(
            "name must be 1-64 chars of [A-Za-z0-9_-]",
        ));
    }
    let kdf = kdf_from_state(&state)?;
    let (record, seed) = Wallet::create(&req.name, state.network, req.password.as_bytes(), kdf)
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let db = open_db(&state)?;
    db.save_wallet(&record)
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let addr = Wallet::address_at(&seed, state.network, 0)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    db.record_address(
        &req.name,
        0,
        &addr.address,
        &addr.pubkey_compressed,
        &addr.script_pubkey,
    )
    .map_err(|e| ApiError::internal(&e.to_string()))?;
    Ok(api_json(
        StatusCode::CREATED,
        &serde_json::json!({
            "name": req.name,
            "network": format!("{:?}", state.network).to_lowercase(),
            "address0": addr.address,
            "note": "seed is Argon2id+AEAD sealed at rest; log in to use this wallet",
        }),
    ))
}

/// Wallet names only (public data, needed for the login dropdown).
pub async fn wallet_list(State(state): State<ApiState>) -> Result<Response, ApiError> {
    let db = open_db(&state)?;
    let names = db
        .list_wallets()
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({"wallets": names}),
    ))
}

#[derive(Deserialize)]
pub struct BalanceQuery {
    pub address: Option<String>,
}

pub async fn wallet_balance(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<BalanceQuery>,
) -> Result<Response, ApiError> {
    AuthSession::require(&state, &headers)?;
    let db = open_db(&state)?;
    let total = db
        .tracked_balance_koinu(q.address.as_deref())
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let utxos = db
        .list_utxos(q.address.as_deref())
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "balance_koinu": total,
            "utxo_count": utxos.len(),
            "note": "local tracked view; chain scans / manual adds credit UTXOs here",
        }),
    ))
}

#[derive(Deserialize)]
pub struct AddressesQuery {
    pub from: Option<u32>,
    pub limit: Option<u32>,
}

pub async fn wallet_addresses(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<AddressesQuery>,
) -> Result<Response, ApiError> {
    let session = AuthSession::require(&state, &headers)?.0;
    let from = q.from.unwrap_or(0);
    let limit = q.limit.unwrap_or(5).min(20);
    let db = open_db(&state)?;
    let mut out = Vec::new();
    for index in from..from.saturating_add(limit) {
        let addr = Wallet::address_at(&session.seed, state.network, index)
            .map_err(|e| ApiError::internal(&e.to_string()))?;
        // Best-effort tracking record (public data only).
        let _ = db.record_address(
            &session.wallet,
            index,
            &addr.address,
            &addr.pubkey_compressed,
            &addr.script_pubkey,
        );
        out.push(serde_json::json!({
            "index": addr.index,
            "address": addr.address,
            "pubkey_compressed": hex::encode(&addr.pubkey_compressed),
            "script_pubkey": hex::encode(&addr.script_pubkey),
        }));
    }
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({"addresses": out}),
    ))
}

// ---------------------------------------------------------------------------
// PQ keys: server-side keygen, metadata list, public-only export
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct PqKeygenReq {
    pub algorithm: String,
}

fn pq_key_public(key: &crate::api::auth::StoredPqKey) -> serde_json::Value {
    let s = crate::crypto::scheme(key.algorithm);
    serde_json::json!({
        "id": key.id,
        "algorithm": key.algorithm.name(),
        "pk_len": key.pk.len(),
        "sk_len": key.sk.len(),
        "sig_max": s.signature_len_max(),
        "sig_exact": s.signature_len_exact(),
        "pk_prefix": hex::encode(&key.pk[..key.pk.len().min(16)]),
        "fingerprint": key.fingerprint,
        "created_at": key.created_at,
    })
}

pub async fn pq_keygen(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<PqKeygenReq>,
) -> Result<Response, ApiError> {
    let session = Authed::require(&state, &headers)?.0;
    let algorithm = Algorithm::parse(&req.algorithm).ok_or_else(|| {
        ApiError::bad_request("unknown algorithm (want falcon512|dilithium2|raccoong44)")
    })?;
    if !algorithm.is_pq() {
        return Err(ApiError::bad_request("pq keygen needs a PQ algorithm"));
    }
    let scheme = crate::crypto::scheme(algorithm);
    if !scheme.is_available() {
        return Err(ApiError::unavailable(&format!(
            "{algorithm} backend unavailable in this build (needs native libdogecoin)"
        )));
    }
    let kp = tokio::task::spawn_blocking(move || scheme.keygen())
        .await
        .map_err(|e| ApiError::internal(&format!("keygen task: {e}")))?
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let stored = state
        .sessions
        .insert_pq_key(&session.id, algorithm, kp.pk, kp.sk)
        .ok_or_else(|| ApiError::unauthorized("session expired; log in again"))?;
    let mut v = pq_key_public(&stored);
    v["note"] = serde_json::json!(
        "secret key stays server-side under this id; export only ever carries public material"
    );
    Ok(api_json(StatusCode::CREATED, &v))
}

pub async fn pq_keys(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let session = AuthSession::require(&state, &headers)?.0;
    let session = state
        .sessions
        .get(&session.id)
        .ok_or_else(|| ApiError::unauthorized("session expired; log in again"))?;
    let mut keys: Vec<serde_json::Value> = session.pq_keys.values().map(pq_key_public).collect();
    keys.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Ok(api_json(StatusCode::OK, &serde_json::json!({"keys": keys})))
}

#[derive(Deserialize)]
pub struct PqExportQuery {
    pub id: String,
}

/// Public-material export ONLY (algorithm, sizes, full public key,
/// fingerprint). Secret keys are never exported over HTTP.
pub async fn pq_export(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<PqExportQuery>,
) -> Result<Response, ApiError> {
    let session = AuthSession::require(&state, &headers)?.0;
    let key = state
        .sessions
        .pq_key(&session.id, &q.id)
        .ok_or_else(|| ApiError::not_found("no such pq key in this session"))?;
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "id": key.id,
            "algorithm": key.algorithm.name(),
            "pk_hex": hex::encode(&key.pk),
            "pk_len": key.pk.len(),
            "fingerprint": key.fingerprint,
            "created_at": key.created_at,
            "note": "public material only; the secret key never leaves server memory",
        }),
    ))
}

// ---------------------------------------------------------------------------
// Send: preview (sign nothing) / build (sign + store) / broadcast (explicit)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct PreviewReq {
    pub to: String,
    pub amount_koinu: i64,
    pub fee_koinu: Option<i64>,
    pub change: Option<String>,
    pub mode: String,
}

struct FundedBase {
    base: TxTemplate,
    selection: Selection,
    change_value: i64,
    change_spk: Option<Vec<u8>>,
    fee_koinu: i64,
}

/// Select UTXOs and build the unsigned TX_BASE template.
///
/// `extra_koinu` is the carrier lockup for reveal modes (funded at max-parts,
/// spent at actual). When `first_is_change` (reveal modes), the change output
/// comes FIRST: the commitment builder deducts the carrier total from output 0
/// (pinned upstream rule), so output 0 must be the change — which funding
/// guarantees covers the max lockup. The reserve is part of the change output,
/// not additional spend, so the implicit fee stays exactly `fee_koinu`.
fn fund_base(
    state: &ApiState,
    to: &str,
    amount_koinu: i64,
    fee_opt: Option<i64>,
    change_opt: Option<&str>,
    extra_koinu: i64,
    first_is_change: bool,
) -> Result<FundedBase, ApiError> {
    if amount_koinu <= 0 {
        return Err(ApiError::bad_request("amount_koinu must be positive"));
    }
    let cfg = state.config();
    let fee_koinu = fee_opt.unwrap_or(cfg.wallet.tx_c_min_koinu);
    check_tx_c_fee(fee_koinu, cfg.wallet.tx_c_min_koinu)
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let (version, hash) = wallet::decode_address(to)
        .map_err(|e| ApiError::bad_request(&format!("bad to address: {e}")))?;
    if version != state.network.p2pkh_prefix() {
        return Err(ApiError::bad_request("to address is for another network"));
    }
    let dest_spk = wallet::p2pkh_script(&hash);
    let db = open_db(state)?;
    let candidates: Vec<Utxo> = db
        .list_utxos(None)
        .map_err(|e| ApiError::internal(&e.to_string()))?
        .iter()
        .map(Into::into)
        .collect();
    if candidates.is_empty() {
        return Err(ApiError::bad_request(
            "no tracked UTXOs (fund the wallet / add UTXOs first)",
        ));
    }
    let need = amount_koinu
        .saturating_add(fee_koinu)
        .saturating_add(extra_koinu);
    let selection =
        select_utxos(&candidates, need).map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let change_value = selection
        .change(need)
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let change_addr_spk = |change_addr: &str| -> Result<Vec<u8>, ApiError> {
        let (cv, ch) = wallet::decode_address(change_addr)
            .map_err(|e| ApiError::bad_request(&format!("bad change address: {e}")))?;
        if cv != state.network.p2pkh_prefix() {
            return Err(ApiError::bad_request(
                "change address is for another network",
            ));
        }
        Ok(wallet::p2pkh_script(&ch))
    };
    let (vout, change_value, change_spk) = if first_is_change {
        // Change-full output first: inputs - amount - fee (>= extra by funding).
        let change_full = selection
            .total_koinu
            .checked_sub(amount_koinu)
            .and_then(|v| v.checked_sub(fee_koinu))
            .filter(|v| *v > 0)
            .ok_or_else(|| ApiError::bad_request("selection cannot cover amount+fee"))?;
        if change_full < extra_koinu {
            return Err(ApiError::bad_request(&format!(
                "change {change_full} koinu cannot cover the {extra_koinu} koinu carrier lockup; add funds"
            )));
        }
        let change_addr = change_opt.ok_or_else(|| {
            ApiError::bad_request(
                "reveal modes always produce change (carrier lockup source); pass a change address",
            )
        })?;
        let spk = change_addr_spk(change_addr)?;
        (
            vec![
                TxOut {
                    value_koinu: change_full,
                    script_pubkey: spk.clone(),
                },
                TxOut {
                    value_koinu: amount_koinu,
                    script_pubkey: dest_spk,
                },
            ],
            change_full,
            Some(spk),
        )
    } else {
        let mut vout = vec![TxOut {
            value_koinu: amount_koinu,
            script_pubkey: dest_spk,
        }];
        let mut change_spk = None;
        if change_value > 0 {
            let change_addr = change_opt.ok_or_else(|| {
                ApiError::bad_request(&format!(
                    "inputs exceed amount+fee by {change_value} koinu; pass change address"
                ))
            })?;
            let spk = change_addr_spk(change_addr)?;
            vout.push(TxOut {
                value_koinu: change_value,
                script_pubkey: spk.clone(),
            });
            change_spk = Some(spk);
        }
        (vout, change_value, change_spk)
    };
    let vin = selection
        .inputs
        .iter()
        .map(|u| crate::transaction::TxIn::unsigned(u.txid_serial, u.vout))
        .collect();
    Ok(FundedBase {
        base: TxTemplate::new(vin, vout),
        selection,
        change_value,
        change_spk,
        fee_koinu,
    })
}

fn selection_json(sel: &Selection) -> serde_json::Value {
    serde_json::json!({
        "inputs": sel.inputs.iter().map(|u| serde_json::json!({
            "outpoint": u.outpoint(),
            "value_koinu": u.value_koinu,
        })).collect::<Vec<_>>(),
        "total_koinu": sel.total_koinu,
    })
}

pub async fn send_preview(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<PreviewReq>,
) -> Result<Response, ApiError> {
    AuthSession::require(&state, &headers)?;
    let mode = TxMode::parse(&req.mode).ok_or_else(|| ApiError::bad_request("unknown mode"))?;
    // Fund at max-parts so the preview covers the worst case.
    let est = estimate_for(mode, &state);
    let funded = fund_base(
        &state,
        &req.to,
        req.amount_koinu,
        req.fee_koinu,
        req.change.as_deref(),
        est.carrier_total_max_koinu,
        mode.wants_reveal(),
    )?;
    let base_hex = hex::encode(funded.base.serialize());
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "mode": mode.name(),
            "available": mode.is_supported(),
            "selection": selection_json(&funded.selection),
            "to": req.to,
            "amount_koinu": req.amount_koinu,
            "change_koinu": funded.change_value,
            "fee_koinu": funded.fee_koinu,
            "carrier_reserve_max_koinu": est.carrier_total_max_koinu,
            "estimate": est,
            "unsigned_base_hex": base_hex,
            "unsigned_template_id": funded.base.txid_hex(),
            "signed": false,
            "warnings": [
                "Preview only: nothing signed, nothing stored, nothing broadcast.",
                HONESTY,
            ],
        }),
    ))
}

#[derive(Deserialize)]
pub struct BuildReq {
    pub to: String,
    pub amount_koinu: i64,
    pub fee_koinu: Option<i64>,
    pub change: Option<String>,
    pub mode: String,
    pub pq_key_id: Option<String>,
}

/// ECDSA-sign every input of `tx` with wallet-derived keys. `input_spks` is
/// the spent script per input (from the selected UTXOs).
fn sign_all_inputs(
    tx: &mut TxTemplate,
    session: &crate::api::auth::Session,
    network: crate::config::Network,
    input_spks: &[Vec<u8>],
) -> Result<(), ApiError> {
    for (i, spk) in input_spks.iter().enumerate() {
        let index = find_owned_index(&session.seed, network, spk).ok_or_else(|| {
            ApiError::bad_request(&format!(
                "input {i} spends an output this wallet cannot sign (unknown derivation index)"
            ))
        })?;
        let sk = wallet::derive_ecdsa_sk(&session.seed, index)
            .map_err(|e| ApiError::internal(&e.to_string()))?;
        crate::transaction::sign::sign_p2pkh_input(tx, i, spk, &sk)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    }
    Ok(())
}

pub async fn send_build(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<BuildReq>,
) -> Result<Response, ApiError> {
    let session = Authed::require(&state, &headers)?.0;
    let mode = TxMode::parse(&req.mode).ok_or_else(|| ApiError::bad_request("unknown mode"))?;
    if !mode.is_supported() {
        return Err(ApiError::unavailable(&format!(
            "{mode} needs a backend unavailable in this build (native libdogecoin)"
        )));
    }
    let cfg = state.config();
    let session = state
        .sessions
        .get(&session.id)
        .ok_or_else(|| ApiError::unauthorized("session expired; log in again"))?;

    // Resolve the PQ key (if any) before funding so errors surface early.
    let pq_algo = mode.pq_algorithm();
    let pq_key = match (pq_algo, req.pq_key_id.as_deref()) {
        (None, _) => None,
        (Some(a), Some(id)) => {
            let key = state
                .sessions
                .pq_key(&session.id, id)
                .ok_or_else(|| ApiError::bad_request("unknown pq_key_id for this session"))?;
            if key.algorithm != a {
                return Err(ApiError::bad_request(&format!(
                    "pq key is {}, mode needs {a}",
                    key.algorithm
                )));
            }
            Some(key)
        }
        (Some(a), None) => {
            return Err(ApiError::bad_request(&format!(
                "{mode} needs pq_key_id (generate a {a} key first)"
            )))
        }
    };

    // Funding headroom: max parts for reveal modes, 0 for commit/standard.
    let max_parts: usize = match (&pq_key, mode.wants_reveal()) {
        (Some(k), true) => {
            let s = crate::crypto::scheme(k.algorithm);
            expected_parts(k.pk.len() + s.signature_len_max()) as usize
        }
        _ => 0,
    };
    let carrier_each = cfg.wallet.carrier_output_koinu;
    check_carrier_output(carrier_each, carrier_each)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let funded = fund_base(
        &state,
        &req.to,
        req.amount_koinu,
        req.fee_koinu,
        req.change.as_deref(),
        max_parts as i64 * carrier_each,
        mode.wants_reveal(),
    )?;
    let input_spks: Vec<Vec<u8>> = funded
        .selection
        .inputs
        .iter()
        .map(|u| u.script_pubkey.clone())
        .collect();

    let db = open_db(&state)?;
    let created_at = now_unix();

    // Standard: sign inputs, store, done.
    if pq_algo.is_none() {
        let mut tx = funded.base.clone();
        sign_all_inputs(&mut tx, &session, state.network, &input_spks)?;
        let txid = tx.txid_hex();
        let raw_hex = hex::encode(tx.serialize());
        db.record_tx(&StoredTx {
            txid_hex: txid.clone(),
            mode: mode.name().to_string(),
            raw_hex: raw_hex.clone(),
            created_at,
            confirmations: 0,
            block_height: None,
        })
        .map_err(|e| ApiError::internal(&e.to_string()))?;
        // Spent UTXOs leave the tracked set.
        for u in &funded.selection.inputs {
            let _ = db.delete_utxo(&u.txid_hex(), u.vout);
        }
        return Ok(api_json(
            StatusCode::CREATED,
            &serde_json::json!({
                "mode": mode.name(),
                "txc_hex": raw_hex,
                "txc_txid": txid,
                "selection": selection_json(&funded.selection),
                "fee_koinu": funded.fee_koinu,
                "broadcast": {"done": false, "hint": "NOT broadcast. POST /api/send/broadcast {txid, confirm:true} to broadcast."},
                "honesty": HONESTY,
            }),
        ));
    }

    // PQ path: sighash TX_BASE -> PQ-sign -> commit -> TX_C -> ECDSA-sign.
    let key = pq_key.expect("pq mode has key");
    let algo = key.algorithm;
    let scheme = crate::crypto::scheme(algo);
    let message = sighash32(&funded.base, 0, &input_spks[0], SIGHASH_ALL)
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let sk_bytes = key.sk.as_bytes().to_vec();
    let message32 = message;
    let pq_sig = tokio::task::spawn_blocking(move || scheme.sign(&sk_bytes, &message32))
        .await
        .map_err(|e| ApiError::internal(&format!("pq sign task: {e}")))?
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let commit = commitment::commitment32(&key.pk, &pq_sig);
    let actual_parts: usize = if mode.wants_reveal() {
        expected_parts(key.pk.len() + pq_sig.len()) as usize
    } else {
        0
    };
    let (mut txc, opreturn) = crate::transaction::commit::build_commit_tx(
        &funded.base,
        algo,
        &commit,
        actual_parts,
        carrier_each,
    )
    .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    sign_all_inputs(&mut txc, &session, state.network, &input_spks)?;
    let txc_txid = txc.txid_hex();
    let txc_hex = hex::encode(txc.serialize());
    db.record_tx(&StoredTx {
        txid_hex: txc_txid.clone(),
        mode: mode.name().to_string(),
        raw_hex: txc_hex.clone(),
        created_at,
        confirmations: 0,
        block_height: None,
    })
    .map_err(|e| ApiError::internal(&e.to_string()))?;

    // Reveal: sweep carrier outputs back to ourselves minus the per-KB fee.
    let mut txr_json = serde_json::json!(null);
    let mut txr_fee = 0i64;
    if mode.wants_reveal() {
        let txc_serial = crate::transaction::txid_hex_to_serial(&txc_txid)
            .map_err(|e| ApiError::internal(&e.to_string()))?;
        let carrier_start = funded.base.vout.len() + 1; // after base outs + OP_RETURN
        let outpoints: Vec<([u8; 32], u32)> = (0..actual_parts)
            .map(|k| (txc_serial, (carrier_start + k) as u32))
            .collect();
        let dest_spk = match funded.change_spk.clone() {
            Some(s) => s,
            None => {
                Wallet::address_at(&session.seed, state.network, 0)
                    .map_err(|e| ApiError::internal(&e.to_string()))?
                    .script_pubkey
            }
        };
        // Measure with fee 0, then rebuild with the enforced per-KB fee.
        let probe = crate::transaction::reveal::build_reveal_tx(
            algo,
            &outpoints,
            &key.pk,
            &pq_sig,
            dest_spk.clone(),
            carrier_each,
            0,
        )
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        txr_fee = required_tx_r_fee(probe.serialized_len(), cfg.wallet.tx_r_per_kb_koinu);
        check_tx_r_fee(
            txr_fee,
            probe.serialized_len(),
            cfg.wallet.tx_r_per_kb_koinu,
        )
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let txr = crate::transaction::reveal::build_reveal_tx(
            algo,
            &outpoints,
            &key.pk,
            &pq_sig,
            dest_spk,
            carrier_each,
            txr_fee,
        )
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let txr_txid = txr.txid_hex();
        let txr_hex = hex::encode(txr.serialize());
        db.record_tx(&StoredTx {
            txid_hex: txr_txid.clone(),
            mode: format!("{}/txr", mode.name()),
            raw_hex: txr_hex.clone(),
            created_at,
            confirmations: 0,
            block_height: None,
        })
        .map_err(|e| ApiError::internal(&e.to_string()))?;
        txr_json =
            serde_json::json!({"txr_hex": txr_hex, "txr_txid": txr_txid, "fee_koinu": txr_fee});
    }

    for u in &funded.selection.inputs {
        let _ = db.delete_utxo(&u.txid_hex(), u.vout);
    }
    Ok(api_json(
        StatusCode::CREATED,
        &serde_json::json!({
            "mode": mode.name(),
            "algorithm": algo.name(),
            "txc_hex": txc_hex,
            "txc_txid": txc_txid,
            "commitment_hex": hex::encode(commit),
            "opreturn_hex": hex::encode(opreturn),
            "pk_len": key.pk.len(),
            "sig_len": pq_sig.len(),
            "pq_fingerprint": key.fingerprint,
            "parts": actual_parts,
            "selection": selection_json(&funded.selection),
            "fee_koinu": funded.fee_koinu,
            "carrier_each_koinu": if actual_parts == 0 { 0 } else { carrier_each },
            "reveal": txr_json,
            "txr_fee_koinu": txr_fee,
            "broadcast": {"done": false, "hint": "NOT broadcast. POST /api/send/broadcast {txid, confirm:true} to broadcast each tx."},
            "honesty": HONESTY,
        }),
    ))
}

#[derive(Deserialize)]
pub struct BroadcastReq {
    /// Locally tracked txid (preferred) or raw hex (exactly one).
    pub txid: Option<String>,
    pub raw_hex: Option<String>,
    /// Explicit confirmation. Must be true; absence refuses.
    pub confirm: Option<bool>,
}

pub async fn send_broadcast(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<BroadcastReq>,
) -> Result<Response, ApiError> {
    Authed::require(&state, &headers)?;
    if req.confirm != Some(true) {
        return Err(ApiError::bad_request(
            "broadcast needs explicit {confirm:true}",
        ));
    }
    let raw_hex = match (req.txid.as_deref(), req.raw_hex.as_deref()) {
        (Some(txid), None) => {
            let db = open_db(&state)?;
            db.get_tx(txid)
                .map_err(|e| ApiError::internal(&e.to_string()))?
                .ok_or_else(|| ApiError::not_found("no tracked tx with that txid"))?
                .raw_hex
        }
        (None, Some(raw)) => raw.to_string(),
        _ => return Err(ApiError::bad_request("pass exactly one of txid / raw_hex")),
    };
    let cfg = state.config();
    let network = state.network;
    let policy = BroadcastPolicy::from_config(network, &cfg.security);
    let backend = cfg.blockchain.backend.clone();
    let out = tokio::task::spawn_blocking(move || broadcast_via(&cfg, network, &policy, &raw_hex))
        .await
        .map_err(|e| ApiError::internal(&format!("broadcast task: {e}")))??;
    // Track locally on success.
    if let Some(txid) = req.txid.as_deref() {
        if let Ok(db) = open_db(&state) {
            let _ = db.set_confirmations(txid, 0, None);
        }
    }
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "txid": out.0,
            "backend": backend,
            "note": out.1,
        }),
    ))
}

/// Blocking broadcast through the configured backend. Returns (txid, note).
fn broadcast_via(
    cfg: &crate::config::Config,
    network: crate::config::Network,
    policy: &BroadcastPolicy,
    raw_hex: &str,
) -> Result<(String, String), ApiError> {
    // Policy first, so even unreachable backends refuse identically.
    policy.check(BroadcastConfirm::confirmed()).map_err(|e| {
        if matches!(e, crate::blockchain::ChainError::Refused(_)) {
            ApiError::forbidden(&e.to_string())
        } else {
            ApiError::internal(&e.to_string())
        }
    })?;
    match cfg.blockchain.backend.as_str() {
        "mock" => {
            let provider = MockProvider::new(network, 0).with_policy(policy.clone());
            let txid = provider
                .broadcast(raw_hex, BroadcastConfirm::confirmed())
                .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            Ok((
                txid,
                "mock backend: validated and recorded locally; NOT sent to any network".to_string(),
            ))
        }
        "core-rpc" => {
            let provider = CoreRpcProvider::new(
                network,
                &cfg.blockchain.core_rpc_url,
                &cfg.blockchain.core_rpc_user,
            )
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            let password = rpc_password()
                .ok_or_else(|| ApiError::bad_request("core-rpc needs env DOGECOIN_RPC_PASSWORD"))?;
            let txid = provider
                .live_broadcast(&password, policy, raw_hex, BroadcastConfirm::confirmed())
                .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            Ok((txid, "broadcast via Dogecoin Core RPC".to_string()))
        }
        "electrum" => {
            let url = cfg.blockchain.electrum_url.clone().ok_or_else(|| {
                ApiError::bad_request("electrum backend needs electrum_url in settings")
            })?;
            let provider = ElectrumProvider::new(network, &url)
                .map_err(|e| ApiError::bad_request(&e.to_string()))?
                .with_policy(policy.clone());
            let txid = provider
                .broadcast(raw_hex, BroadcastConfirm::confirmed())
                .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            Ok((txid, "broadcast via Electrum".to_string()))
        }
        "third-party" => {
            let base = cfg.blockchain.third_party_url.clone().ok_or_else(|| {
                ApiError::bad_request("third-party backend needs third_party_url in settings")
            })?;
            let provider = ThirdPartyProvider::new(network, &base)
                .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            let body = serde_json::json!({"raw_hex": raw_hex}).to_string();
            let (code, resp) = crate::blockchain::http::post_json(
                &provider.broadcast_url(),
                None,
                &body,
                Duration::from_secs(15),
            )
            .map_err(|e| ApiError::bad_request(&format!("third-party: {e}")))?;
            if code != 200 {
                return Err(ApiError::bad_request(&format!("third-party http {code}")));
            }
            let v: serde_json::Value = serde_json::from_slice(&resp)
                .map_err(|e| ApiError::bad_request(&format!("third-party json: {e}")))?;
            let txid = v
                .get("txid")
                .and_then(|t| t.as_str())
                .ok_or_else(|| ApiError::bad_request("third-party response has no txid"))?;
            Ok((
                txid.to_string(),
                "broadcast via third-party REST".to_string(),
            ))
        }
        "p2p" => Err(ApiError::unavailable(
            "p2p broadcast needs a native libdogecoin build (run ./install.sh, then rebuild)",
        )),
        other => Err(ApiError::bad_request(&format!("unknown backend '{other}'"))),
    }
}

// ---------------------------------------------------------------------------
// Sweep: spend a pasted WIF key's whole balance into one owned address
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SweepPreviewReq {
    /// Exactly one of `wif` / `secret_hex` (compressed WIF or 64-char hex).
    pub wif: Option<String>,
    pub secret_hex: Option<String>,
    pub to_index: u32,
    pub fee_koinu: Option<i64>,
}

/// Parse exactly one of the two accepted sweep-key formats.
fn parse_sweep_key(
    wif: Option<&str>,
    secret_hex: Option<&str>,
    network: crate::config::Network,
) -> Result<wallet::WifKey, ApiError> {
    match (wif.map(str::trim), secret_hex.map(str::trim)) {
        (Some(w), None) if !w.is_empty() => {
            wallet::parse_wif(w, network).map_err(|e| ApiError::bad_request(&e.to_string()))
        }
        (None, Some(h)) if !h.is_empty() => {
            wallet::parse_secret_hex(h, network).map_err(|e| ApiError::bad_request(&e.to_string()))
        }
        _ => Err(ApiError::bad_request(
            "pass exactly one of wif / secret_hex",
        )),
    }
}

/// Sweep preview: WIF identity + Electrum UTXOs + sweep math. Nothing signed,
/// stored, or broadcast. The WIF is parsed, used, and dropped (zeroized);
/// responses never echo it.
pub async fn sweep_preview(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SweepPreviewReq>,
) -> Result<Response, ApiError> {
    let session = AuthSession::require(&state, &headers)?.0;
    // Validate everything local before touching the network.
    let key = parse_sweep_key(req.wif.as_deref(), req.secret_hex.as_deref(), state.network)?;
    if req.to_index >= 64 {
        return Err(ApiError::bad_request(
            "to_index must be 0-63 (ownership window)",
        ));
    }
    let cfg = state.config();
    let fee_koinu = req.fee_koinu.unwrap_or(cfg.wallet.tx_c_min_koinu);
    check_tx_c_fee(fee_koinu, cfg.wallet.tx_c_min_koinu)
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let dest = Wallet::address_at(&session.seed, state.network, req.to_index)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let url = cfg
        .blockchain
        .electrum_url
        .clone()
        .ok_or_else(|| ApiError::bad_request("sweep needs electrum_url in settings"))?;
    let from = key.address.clone();
    let network = state.network;
    let floor = cfg.wallet.tx_c_min_koinu;
    let out = tokio::task::spawn_blocking(move || {
        let provider = ElectrumProvider::new(network, &url)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let (balance, spk, entries, height) = provider
            .client()
            .live_snapshot(&from)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let utxos: Vec<Utxo> = entries
            .iter()
            .map(|u| {
                Ok(Utxo {
                    txid_serial: crate::transaction::txid_hex_to_serial(&u.tx_hash)
                        .map_err(|_| ApiError::bad_request("electrum returned bad tx_hash"))?,
                    vout: u.tx_pos,
                    script_pubkey: spk.clone(),
                    value_koinu: u.value_koinu,
                })
            })
            .collect::<Result<_, ApiError>>()?;
        let plan = crate::transaction::sweep::build_sweep_tx(
            &utxos,
            &dest.script_pubkey,
            fee_koinu,
            floor,
        )
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let list: Vec<serde_json::Value> = entries
            .iter()
            .map(|u| {
                serde_json::json!({
                    "txid": u.tx_hash,
                    "vout": u.tx_pos,
                    "value_koinu": u.value_koinu,
                    "height": u.height,
                })
            })
            .collect();
        Ok::<_, ApiError>(serde_json::json!({
            "from": from,
            "to": dest.address,
            "to_index": req.to_index,
            "confirmed_koinu": balance.0,
            "unconfirmed_koinu": balance.1,
            "utxo_count": list.len(),
            "utxos": list,
            "total_koinu": plan.total_koinu,
            "fee_koinu": plan.fee_koinu,
            "sweep_koinu": plan.sweep_koinu,
            "height": height,
            "unsigned_template_id": plan.tx.txid_hex(),
            "signed": false,
            "source": "electrum",
            "warnings": [
                "Preview only: nothing signed, nothing stored, nothing broadcast.",
                HONESTY,
            ],
        }))
    })
    .await
    .map_err(|e| ApiError::internal(&format!("sweep task: {e}")))??;
    Ok(api_json(StatusCode::OK, &out))
}

#[derive(Deserialize)]
pub struct SweepBuildReq {
    /// Exactly one of `wif` / `secret_hex` (compressed WIF or 64-char hex).
    pub wif: Option<String>,
    pub secret_hex: Option<String>,
    pub to_index: u32,
    pub fee_koinu: Option<i64>,
}

/// Sweep build: re-fetch, build, sign every input with the WIF secret, verify
/// every input (fail closed), and record the tx for broadcast + explorer.
/// Broadcast is separate: POST /api/send/broadcast {txid, confirm:true}.
pub async fn sweep_build(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SweepBuildReq>,
) -> Result<Response, ApiError> {
    let session = Authed::require(&state, &headers)?.0;
    let key = parse_sweep_key(req.wif.as_deref(), req.secret_hex.as_deref(), state.network)?;
    if req.to_index >= 64 {
        return Err(ApiError::bad_request(
            "to_index must be 0-63 (ownership window)",
        ));
    }
    let cfg = state.config();
    let fee_koinu = req.fee_koinu.unwrap_or(cfg.wallet.tx_c_min_koinu);
    check_tx_c_fee(fee_koinu, cfg.wallet.tx_c_min_koinu)
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let session = state
        .sessions
        .get(&session.id)
        .ok_or_else(|| ApiError::unauthorized("session expired; log in again"))?;
    let dest = Wallet::address_at(&session.seed, state.network, req.to_index)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let url = cfg
        .blockchain
        .electrum_url
        .clone()
        .ok_or_else(|| ApiError::bad_request("sweep needs electrum_url in settings"))?;
    let from = key.address.clone();
    let secret = key.secret.clone();
    let network = state.network;
    let floor = cfg.wallet.tx_c_min_koinu;
    let db_path = state.db_path.clone();
    let to_index = req.to_index;
    let out = tokio::task::spawn_blocking(move || {
        let provider =
            ElectrumProvider::new(network, &url).map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let (_, spk, entries, _) = provider
            .client()
            .live_snapshot(&from)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let utxos: Vec<Utxo> = entries
            .iter()
            .map(|u| {
                Ok(Utxo {
                    txid_serial: crate::transaction::txid_hex_to_serial(&u.tx_hash)
                        .map_err(|_| ApiError::bad_request("electrum returned bad tx_hash"))?,
                    vout: u.tx_pos,
                    script_pubkey: spk.clone(),
                    value_koinu: u.value_koinu,
                })
            })
            .collect::<Result<_, ApiError>>()?;
        let mut plan = crate::transaction::sweep::build_sweep_tx(
            &utxos,
            &dest.script_pubkey,
            fee_koinu,
            floor,
        )
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        for (i, u) in utxos.iter().enumerate() {
            crate::transaction::sign::sign_p2pkh_input(
                &mut plan.tx,
                i,
                &u.script_pubkey,
                secret.as_bytes(),
            )
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        }
        // Fail closed: every input must verify before we return anything.
        for (i, u) in utxos.iter().enumerate() {
            if !crate::transaction::sign::verify_p2pkh_input(&plan.tx, i, &u.script_pubkey) {
                return Err(ApiError::internal(&format!(
                    "sweep input {i} failed self-verification; refusing"
                )));
            }
        }
        let raw_hex = hex::encode(plan.tx.serialize());
        let txid = plan.tx.txid_hex();
        let db = Storage::open(&db_path).map_err(|e| ApiError::internal(&e.to_string()))?;
        db.record_tx(&StoredTx {
            txid_hex: txid.clone(),
            mode: "sweep".to_string(),
            raw_hex: raw_hex.clone(),
            created_at: now_unix(),
            confirmations: 0,
            block_height: None,
        })
        .map_err(|e| ApiError::internal(&e.to_string()))?;
        Ok::<_, ApiError>(serde_json::json!({
            "from": from,
            "to": dest.address,
            "to_index": to_index,
            "txid": txid,
            "raw_hex": raw_hex,
            "total_koinu": plan.total_koinu,
            "fee_koinu": plan.fee_koinu,
            "sweep_koinu": plan.sweep_koinu,
            "inputs": utxos.len(),
            "signed": true,
            "broadcast": {"done": false, "hint": "NOT broadcast. POST /api/send/broadcast {txid, confirm:true} to broadcast."},
            "honesty": HONESTY,
        }))
    })
    .await
    .map_err(|e| ApiError::internal(&format!("sweep task: {e}")))??;
    Ok(api_json(StatusCode::CREATED, &out))
}

// ---------------------------------------------------------------------------
// Explorer: local + provider tx detail (structural, honest about unknowns)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct TxListQuery {
    pub limit: Option<u32>,
}

pub async fn tx_list(
    State(state): State<ApiState>,
    Query(q): Query<TxListQuery>,
) -> Result<Response, ApiError> {
    let db = open_db(&state)?;
    let txs = db
        .list_txs(q.limit.unwrap_or(50).min(200))
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let list: Vec<serde_json::Value> = txs
        .iter()
        .map(|t| {
            serde_json::json!({
                "txid": t.txid_hex,
                "mode": t.mode,
                "size_bytes": t.raw_hex.len() / 2,
                "created_at": t.created_at,
                "confirmations": t.confirmations,
                "block_height": t.block_height,
            })
        })
        .collect();
    Ok(api_json(StatusCode::OK, &serde_json::json!({"txs": list})))
}

#[derive(Deserialize)]
pub struct TxDetailQuery {
    /// Pasted raw hex (takes precedence over lookups when present).
    pub raw: Option<String>,
    /// Input-0 spent scriptPubKey hex: enables the ECDSA check on input 0.
    pub spk0: Option<String>,
}

/// Resolve raw tx hex: pasted `raw` > local db > chain provider.
fn resolve_raw_hex(
    state: &ApiState,
    txid: &str,
    raw_override: Option<&str>,
) -> Result<(String, String), ApiError> {
    if let Some(raw) = raw_override {
        let raw = raw.trim();
        if hex::decode(raw).is_err() {
            return Err(ApiError::bad_request("raw is not hex"));
        }
        return Ok((raw.to_string(), "pasted".to_string()));
    }
    let db = open_db(state)?;
    if let Some(t) = db
        .get_tx(txid)
        .map_err(|e| ApiError::internal(&e.to_string()))?
    {
        return Ok((t.raw_hex, "local-db".to_string()));
    }
    let cfg = state.config();
    match cfg.blockchain.backend.as_str() {
        "core-rpc" => {
            let provider = CoreRpcProvider::new(
                state.network,
                &cfg.blockchain.core_rpc_url,
                &cfg.blockchain.core_rpc_user,
            )
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            let password = rpc_password()
                .ok_or_else(|| ApiError::bad_request("core-rpc needs env DOGECOIN_RPC_PASSWORD"))?;
            let txid_owned = txid.to_string();
            let found =
                tokio::task::block_in_place(|| provider.live_raw_tx(&password, &txid_owned))
                    .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            found
                .map(|raw| (raw, "core-rpc".to_string()))
                .ok_or_else(|| {
                    ApiError::not_found("tx not in local db and Core reports no such tx")
                })
        }
        "electrum" => {
            let url = cfg.blockchain.electrum_url.clone().ok_or_else(|| {
                ApiError::bad_request("electrum backend needs electrum_url in settings")
            })?;
            let provider = ElectrumProvider::new(state.network, &url)
                .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            let txid_owned = txid.to_string();
            let found = tokio::task::block_in_place(|| provider.raw_tx(&txid_owned))
                .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            found
                .map(|raw| (raw, "electrum".to_string()))
                .ok_or_else(|| {
                    ApiError::not_found("tx not in local db and Electrum reports no such tx")
                })
        }
        "third-party" => {
            let base = cfg.blockchain.third_party_url.clone().ok_or_else(|| {
                ApiError::bad_request("third-party backend needs third_party_url in settings")
            })?;
            let provider = ThirdPartyProvider::new(state.network, &base)
                .map_err(|e| ApiError::bad_request(&e.to_string()))?;
            let (code, resp) = tokio::task::block_in_place(|| {
                crate::blockchain::http::get(&provider.tx_url(txid), Duration::from_secs(15))
            })
            .map_err(|e| ApiError::bad_request(&format!("third-party: {e}")))?;
            if code == 404 {
                return Err(ApiError::not_found(
                    "tx not in local db and third-party reports 404",
                ));
            }
            if code != 200 {
                return Err(ApiError::bad_request(&format!("third-party http {code}")));
            }
            let v: serde_json::Value = serde_json::from_slice(&resp)
                .map_err(|e| ApiError::bad_request(&format!("third-party json: {e}")))?;
            let raw = v
                .as_str()
                .or_else(|| v.get("raw_hex").and_then(|x| x.as_str()))
                .or_else(|| v.get("hex").and_then(|x| x.as_str()))
                .ok_or_else(|| ApiError::bad_request("third-party tx response has no raw hex"))?;
            Ok((raw.to_string(), "third-party".to_string()))
        }
        "mock" => Err(ApiError::not_found(
            "tx not in local db (mock backend is offline; paste raw hex to inspect)",
        )),
        "p2p" => Err(ApiError::unavailable(
            "p2p tx fetch needs a native libdogecoin build",
        )),
        other => Err(ApiError::bad_request(&format!("unknown backend '{other}'"))),
    }
}

fn script_kind(spk: &[u8], prefix: u8) -> serde_json::Value {
    if spk.len() == OPRETURN_SCRIPT_LEN && spk.starts_with(&OPRETURN_PREFIX) {
        return match commitment::parse_opreturn(spk) {
            Ok((algo, commit)) => serde_json::json!({
                "kind": "opreturn-commit",
                "algorithm": algo.name(),
                "commit_hex": hex::encode(commit),
            }),
            Err(_) => serde_json::json!({"kind": "opreturn-noncanonical"}),
        };
    }
    if !spk.is_empty() && spk[0] == 0x6a {
        return serde_json::json!({"kind": "opreturn-other"});
    }
    if spk == CARRIER_SPK {
        return serde_json::json!({"kind": "p2sh-carrier", "canonical": true});
    }
    if let Some(hash) = wallet::parse_p2pkh_script(spk) {
        let address = wallet::encode_address(prefix, &hash);
        return serde_json::json!({"kind": "p2pkh", "hash160": hex::encode(hash), "address": address});
    }
    if let Some(hash) = wallet::parse_p2sh_script(spk) {
        return serde_json::json!({"kind": "p2sh", "hash160": hex::encode(hash)});
    }
    serde_json::json!({"kind": "other"})
}

pub async fn tx_detail(
    State(state): State<ApiState>,
    Path(txid): Path<String>,
    Query(q): Query<TxDetailQuery>,
) -> Result<Response, ApiError> {
    let (raw_hex, source) = resolve_raw_hex(&state, &txid, q.raw.as_deref())?;
    let raw = hex::decode(&raw_hex).map_err(|_| ApiError::bad_request("stored raw is not hex"))?;
    let tx =
        parse_legacy(&raw).map_err(|e| ApiError::bad_request(&format!("cannot parse tx: {e}")))?;
    let prefix = state.network.p2pkh_prefix();
    let spk0 = match q.spk0.as_deref() {
        Some(s) => {
            Some(hex::decode(s.trim()).map_err(|_| ApiError::bad_request("spk0 is not hex"))?)
        }
        None => None,
    };

    let mut inputs = Vec::new();
    let mut carrier_parts = Vec::new();
    for (n, vin) in tx.vin.iter().enumerate() {
        let mut entry = serde_json::json!({
            "n": n,
            "prev_txid": crate::transaction::serial_to_txid_hex(&vin.prev_txid),
            "vout": vin.vout,
            "script_len": vin.script_sig.len(),
        });
        if vin.script_sig.is_empty() {
            entry["kind"] = serde_json::json!("unsigned");
        } else if let Ok(part) = parse_part_scriptsig(&vin.script_sig) {
            entry["kind"] = serde_json::json!("carrier-part");
            entry["carrier"] = serde_json::json!({
                "tag8": String::from_utf8_lossy(part.algorithm.carrier_tag8().expect("pq")).into_owned(),
                "algorithm": part.algorithm.name(),
                "index": part.index,
                "total": part.total,
                "pk_len": part.pk_len,
                "full_len": part.full_len,
                "data_len": part.data().len(),
            });
            carrier_parts.push(part);
        } else if let Some(pushes) = crate::transaction::sign::parse_pushes(&vin.script_sig) {
            entry["kind"] = if pushes.len() == 2 {
                serde_json::json!("p2pkh-signature")
            } else {
                serde_json::json!("pushes")
            };
            entry["pushes"] = serde_json::json!(pushes.len());
        } else {
            entry["kind"] = serde_json::json!("other");
        }
        entry["ecdsa"] = match (&spk0, n) {
            (Some(spk), 0) => {
                if crate::transaction::sign::verify_p2pkh_input(&tx, 0, spk) {
                    serde_json::json!("valid")
                } else {
                    serde_json::json!("invalid")
                }
            }
            _ => serde_json::json!("unknown"),
        };
        inputs.push(entry);
    }

    let mut outputs = Vec::new();
    let mut opreturn = serde_json::json!(null);
    let mut carrier_count = 0u32;
    let mut carrier_total = 0i64;
    for (n, vout) in tx.vout.iter().enumerate() {
        let kind = script_kind(&vout.script_pubkey, prefix);
        if kind["kind"] == "opreturn-commit" {
            opreturn = serde_json::json!({
                "n": n,
                "algorithm": kind["algorithm"],
                "commit_hex": kind["commit_hex"],
                "script_hex": hex::encode(&vout.script_pubkey),
            });
        }
        if kind["kind"] == "p2sh-carrier" {
            carrier_count += 1;
            carrier_total = carrier_total.saturating_add(vout.value_koinu);
        }
        outputs.push(serde_json::json!({
            "n": n,
            "value_koinu": vout.value_koinu,
            "script_len": vout.script_pubkey.len(),
            "script": kind,
        }));
    }

    // Reveal analysis when every input is a carrier part.
    let mut reveal = serde_json::json!(null);
    if !carrier_parts.is_empty() && carrier_parts.len() == tx.vin.len() {
        let algo = carrier_parts[0].algorithm;
        match reassemble(&carrier_parts) {
            Ok((pk, sig)) => {
                reveal = serde_json::json!({
                    "algorithm": algo.name(),
                    "parts_found": carrier_parts.len(),
                    "parts_total": carrier_parts[0].total,
                    "complete": true,
                    "pk_len": pk.len(),
                    "sig_len": sig.len(),
                    "recommit_hex": hex::encode(commitment::commitment32(&pk, &sig)),
                    "note": "recommit compares against the TX_C OP_RETURN via /api/verify",
                });
            }
            Err(e) => {
                reveal = serde_json::json!({
                    "algorithm": algo.name(),
                    "parts_found": carrier_parts.len(),
                    "complete": false,
                    "error": e.to_string(),
                });
            }
        }
    } else if !carrier_parts.is_empty() {
        reveal = serde_json::json!({
            "complete": false,
            "error": format!("mixed inputs: {} of {} are carrier parts", carrier_parts.len(), tx.vin.len()),
        });
    }

    let db = open_db(&state)?;
    let local = db
        .get_tx(&tx.txid_hex())
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "txid": tx.txid_hex(),
            "queried": txid,
            "source": source,
            "size_bytes": raw.len(),
            "version": tx.version,
            "locktime": tx.locktime,
            "inputs": inputs,
            "outputs": outputs,
            "opreturn": opreturn,
            "carriers": {"count": carrier_count, "total_koinu": carrier_total},
            "reveal": reveal,
            "local": local.map(|t| serde_json::json!({
                "tracked": true, "mode": t.mode,
                "confirmations": t.confirmations, "block_height": t.block_height,
            })).unwrap_or(serde_json::json!({"tracked": false})),
            "honesty": HONESTY,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Verify: commitment-only or full-reveal (offline, mirrors CLI semantics)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct VerifyReq {
    pub txc_hex: String,
    pub txr_hex: Option<String>,
    pub algorithm: Option<String>,
    pub spk_hex: Option<String>,
    pub carrier_total_koinu: Option<i64>,
    pub pk_hex: Option<String>,
    pub sig_hex: Option<String>,
}

fn all_statuses(current: VerificationStatus) -> Vec<serde_json::Value> {
    use VerificationStatus::*;
    [Unknown, CommitmentMissing, CommitmentMatch, CommitmentMismatch, RevealPartial, RevealComplete, FullyVerified, Failed]
        .iter()
        .map(|s| {
            serde_json::json!({"code": s.code(), "name": s.name(), "current": *s == current, "success": s.is_success()})
        })
        .collect()
}

pub async fn verify(Json(req): Json<VerifyReq>) -> Result<Response, ApiError> {
    let algo_name = req.algorithm.as_deref().unwrap_or("falcon512");
    let algo =
        Algorithm::parse(algo_name).ok_or_else(|| ApiError::bad_request("unknown algorithm"))?;
    let txc_raw =
        hex::decode(req.txc_hex.trim()).map_err(|_| ApiError::bad_request("txc_hex is not hex"))?;
    let txc = parse_legacy(&txc_raw)
        .map_err(|e| ApiError::bad_request(&format!("cannot parse TX_C: {e}")))?;
    let report = match req.txr_hex.as_deref() {
        Some(txr_hex) => {
            let spk_hex = req.spk_hex.as_deref().ok_or_else(|| {
                ApiError::bad_request("full reveal needs spk_hex (input-0 scriptPubKey)")
            })?;
            let spk = hex::decode(spk_hex.trim())
                .map_err(|_| ApiError::bad_request("spk_hex is not hex"))?;
            let txr_raw = hex::decode(txr_hex.trim())
                .map_err(|_| ApiError::bad_request("txr_hex is not hex"))?;
            let txr = parse_legacy(&txr_raw)
                .map_err(|e| ApiError::bad_request(&format!("cannot parse TX_R: {e}")))?;
            verify_full_reveal(&txc, &txr, algo, &spk, req.carrier_total_koinu.unwrap_or(0))
        }
        None => {
            let (pk_hex, sig_hex) =
                match (req.pk_hex.as_deref(), req.sig_hex.as_deref()) {
                    (Some(p), Some(s)) => (p, s),
                    _ => return Err(ApiError::bad_request(
                        "commitment check needs pk_hex and sig_hex (or txr_hex for full reveal)",
                    )),
                };
            let pk = hex::decode(pk_hex.trim())
                .map_err(|_| ApiError::bad_request("pk_hex is not hex"))?;
            let sig = hex::decode(sig_hex.trim())
                .map_err(|_| ApiError::bad_request("sig_hex is not hex"))?;
            verify_commitment_only(&txc, algo, &pk, &sig)
        }
    };
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "status": report.status.name(),
            "code": report.status.code(),
            "success": report.status.is_success(),
            "detail": report.detail,
            "algorithm": report.algorithm.map(|a| a.name()),
            "pk_len": report.pk_len,
            "sig_len": report.sig_len,
            "sighash_hex": report.sighash_hex,
            "statuses": all_statuses(report.status),
            "honesty": HONESTY,
        }),
    ))
}

// ---------------------------------------------------------------------------
// Benchmark: real local timings (JSON + CSV)
// ---------------------------------------------------------------------------

pub async fn benchmark() -> Result<Response, ApiError> {
    let samples = tokio::task::spawn_blocking(crate::benchmark::run_benchmark)
        .await
        .map_err(|e| ApiError::internal(&format!("benchmark task: {e}")))?;
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({"samples": samples}),
    ))
}

pub async fn benchmark_csv() -> Result<Response, ApiError> {
    let samples = tokio::task::spawn_blocking(crate::benchmark::run_benchmark)
        .await
        .map_err(|e| ApiError::internal(&format!("benchmark task: {e}")))?;
    let csv = crate::benchmark::to_csv(&samples);
    let mut resp = Response::new(csv.into());
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        "text/csv; charset=utf-8".parse().expect("static header"),
    );
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Settings: sanitized view + allowlisted update (never mainnet gates)
// ---------------------------------------------------------------------------

fn settings_json(state: &ApiState) -> serde_json::Value {
    let cfg = state.config();
    serde_json::json!({
        "network": format!("{:?}", state.network).to_lowercase(),
        "mainnet_explicit": cfg.network.mainnet_explicit,
        "bind": cfg.server.bind,
        "port": cfg.server.port,
        "db_path": cfg.wallet.db_path,
        "fees": {
            "tx_c_min_koinu": cfg.wallet.tx_c_min_koinu,
            "tx_r_per_kb_koinu": cfg.wallet.tx_r_per_kb_koinu,
            "carrier_output_koinu": cfg.wallet.carrier_output_koinu,
        },
        "argon2": {
            "m_cost_kib": cfg.security.argon2_m_cost_kib,
            "t_cost": cfg.security.argon2_t_cost,
            "p_cost": cfg.security.argon2_p_cost,
        },
        "require_broadcast_confirm": cfg.security.require_broadcast_confirm,
        "allow_mainnet_broadcast": cfg.security.allow_mainnet_broadcast,
        "default_algorithm": cfg.pqc.default_algorithm,
        "backend": cfg.blockchain.backend,
        "core_rpc_url": cfg.blockchain.core_rpc_url,
        "core_rpc_user": cfg.blockchain.core_rpc_user,
        "third_party_url": cfg.blockchain.third_party_url,
        "electrum_url": cfg.blockchain.electrum_url,
        "rpc_password_source": "env DOGECOIN_RPC_PASSWORD (never stored, never returned)",
        "note": "network/mainnet gates are read-only here; edit config.toml + restart for those",
    })
}

pub async fn settings_get(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    AuthSession::require(&state, &headers)?;
    Ok(api_json(StatusCode::OK, &settings_json(&state)))
}

#[derive(Deserialize, Default)]
pub struct SettingsUpdate {
    pub backend: Option<String>,
    pub core_rpc_url: Option<String>,
    pub core_rpc_user: Option<String>,
    pub third_party_url: Option<String>,
    pub electrum_url: Option<String>,
    pub tx_c_min_koinu: Option<i64>,
    pub tx_r_per_kb_koinu: Option<i64>,
    pub carrier_output_koinu: Option<i64>,
    pub default_algorithm: Option<String>,
}

pub async fn settings_update(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<SettingsUpdate>,
) -> Result<Response, ApiError> {
    Authed::require(&state, &headers)?;
    let mut cfg = state.config();
    if let Some(b) = req.backend.as_deref() {
        if !["mock", "core-rpc", "electrum", "third-party", "p2p"].contains(&b) {
            return Err(ApiError::bad_request(
                "backend must be mock|core-rpc|electrum|third-party|p2p",
            ));
        }
        cfg.blockchain.backend = b.to_string();
    }
    if let Some(u) = req.core_rpc_url.as_deref() {
        crate::blockchain::http::parse_url(u)
            .map_err(|e| ApiError::bad_request(&format!("bad core_rpc_url: {e}")))?;
        cfg.blockchain.core_rpc_url = u.to_string();
    }
    if let Some(u) = req.core_rpc_user.as_deref() {
        if u.is_empty() {
            return Err(ApiError::bad_request("core_rpc_user must not be empty"));
        }
        cfg.blockchain.core_rpc_user = u.to_string();
    }
    if let Some(u) = req.third_party_url.as_deref() {
        if u.is_empty() {
            cfg.blockchain.third_party_url = None;
        } else {
            crate::blockchain::http::parse_url(u)
                .map_err(|e| ApiError::bad_request(&format!("bad third_party_url: {e}")))?;
            cfg.blockchain.third_party_url = Some(u.to_string());
        }
    }
    if let Some(u) = req.electrum_url.as_deref() {
        if u.is_empty() {
            cfg.blockchain.electrum_url = None;
        } else {
            crate::blockchain::electrum::parse_endpoint(u)
                .map_err(|e| ApiError::bad_request(&format!("bad electrum_url: {e}")))?;
            cfg.blockchain.electrum_url = Some(u.to_string());
        }
    }
    if let Some(v) = req.tx_c_min_koinu {
        if v < 100_000 {
            return Err(ApiError::bad_request("tx_c_min_koinu below floor 100000"));
        }
        cfg.wallet.tx_c_min_koinu = v;
    }
    if let Some(v) = req.tx_r_per_kb_koinu {
        if v < 100_000 {
            return Err(ApiError::bad_request(
                "tx_r_per_kb_koinu below floor 100000/KB",
            ));
        }
        cfg.wallet.tx_r_per_kb_koinu = v;
    }
    if let Some(v) = req.carrier_output_koinu {
        if v < 100_000_000 {
            return Err(ApiError::bad_request(
                "carrier_output_koinu below floor 100000000 (1 DOGE)",
            ));
        }
        cfg.wallet.carrier_output_koinu = v;
    }
    if let Some(a) = req.default_algorithm.as_deref() {
        if Algorithm::parse(a).filter(|x| x.is_pq()).is_none() {
            return Err(ApiError::bad_request(
                "default_algorithm must be falcon512|dilithium2|raccoong44",
            ));
        }
        cfg.pqc.default_algorithm = a.to_string();
    }
    // Persist + publish.
    let toml_text =
        toml::to_string_pretty(&cfg).map_err(|e| ApiError::internal(&format!("toml: {e}")))?;
    std::fs::write(&state.config_path, &toml_text)
        .map_err(|e| ApiError::internal(&format!("writing {}: {e}", state.config_path)))?;
    state.set_config(cfg);
    let mut v = settings_json(&state);
    v["saved_to"] = serde_json::json!(state.config_path);
    Ok(api_json(StatusCode::OK, &v))
}

// ---------------------------------------------------------------------------
// Backup: encrypted envelope export / import (password never stored)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct BackupExportReq {
    pub envelope_password: String,
}

pub async fn backup_export(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<BackupExportReq>,
) -> Result<Response, ApiError> {
    Authed::require(&state, &headers)?;
    if req.envelope_password.is_empty() {
        return Err(ApiError::bad_request("envelope_password is required"));
    }
    let db = open_db(&state)?;
    let network = format!("{:?}", state.network).to_lowercase();
    let mut wallets = Vec::new();
    for name in db
        .list_wallets()
        .map_err(|e| ApiError::internal(&e.to_string()))?
    {
        let w = db
            .load_wallet(&name)
            .map_err(|e| ApiError::internal(&e.to_string()))?
            .expect("listed wallet exists");
        wallets.push(crate::storage::backup::BackupWallet {
            name: w.name,
            network: network.clone(),
            salt_hex: hex::encode(w.salt),
            m_cost_kib: w.kdf.m_cost_kib,
            t_cost: w.kdf.t_cost,
            p_cost: w.kdf.p_cost,
            sealed_seed_hex: hex::encode(&w.sealed_seed),
        });
    }
    let kdf = kdf_from_state(&state)?;
    let json =
        crate::storage::backup::export_backup(req.envelope_password.as_bytes(), kdf, &wallets)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let backup: serde_json::Value =
        serde_json::from_str(&json).map_err(|e| ApiError::internal(&e.to_string()))?;
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "wallets": wallets.len(),
            "backup": backup,
            "note": "encrypted envelope; store offline. Envelope password SHOULD differ from wallet passwords.",
        }),
    ))
}

#[derive(Deserialize)]
pub struct BackupImportReq {
    pub envelope_password: String,
    pub backup: serde_json::Value,
}

pub async fn backup_import(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<BackupImportReq>,
) -> Result<Response, ApiError> {
    Authed::require(&state, &headers)?;
    if req.envelope_password.is_empty() {
        return Err(ApiError::bad_request("envelope_password is required"));
    }
    let wallets = crate::storage::backup::import_backup(
        req.envelope_password.as_bytes(),
        &req.backup.to_string(),
    )
    .map_err(|e| ApiError::bad_request(&format!("backup rejected: {e}")))?;
    let db = open_db(&state)?;
    let (mut imported, mut skipped) = (0u32, 0u32);
    for b in &wallets {
        let salt: [u8; 16] = hex::decode(&b.salt_hex)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or_else(|| ApiError::bad_request("backup wallet salt corrupt"))?;
        let sealed_seed = hex::decode(&b.sealed_seed_hex)
            .map_err(|_| ApiError::bad_request("backup seed corrupt"))?;
        let kdf = KdfParams::new(b.m_cost_kib, b.t_cost, b.p_cost)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let w = Wallet {
            name: b.name.clone(),
            network: state.network,
            salt,
            kdf,
            sealed_seed,
        };
        match db.save_wallet(&w) {
            Ok(()) => imported += 1,
            Err(wallet::WalletError::AlreadyExists(_)) => skipped += 1,
            Err(e) => return Err(ApiError::internal(&e.to_string())),
        }
    }
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({"imported": imported, "skipped": skipped, "total": wallets.len()}),
    ))
}

// ---------------------------------------------------------------------------
// UTXO tracking: list / manual add / remove (experimental; real scans later)
// ---------------------------------------------------------------------------

pub async fn utxo_list(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<BalanceQuery>,
) -> Result<Response, ApiError> {
    AuthSession::require(&state, &headers)?;
    let db = open_db(&state)?;
    let utxos = db
        .list_utxos(q.address.as_deref())
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let list: Vec<serde_json::Value> = utxos
        .iter()
        .map(|u| {
            serde_json::json!({
                "txid": u.txid_hex, "vout": u.vout, "address": u.address,
                "spk": hex::encode(&u.spk), "value_koinu": u.value_koinu, "height": u.height,
            })
        })
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({"utxos": list}),
    ))
}

#[derive(Deserialize)]
pub struct UtxoAddReq {
    pub txid: String,
    pub vout: u32,
    pub address: String,
    pub value_koinu: i64,
    pub height: Option<u32>,
}

pub async fn utxo_add(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<UtxoAddReq>,
) -> Result<Response, ApiError> {
    let session = Authed::require(&state, &headers)?.0;
    if req.txid.len() != 64 || hex::decode(req.txid.trim()).is_err() {
        return Err(ApiError::bad_request("txid must be 64 hex chars"));
    }
    if req.value_koinu <= 0 {
        return Err(ApiError::bad_request("value_koinu must be positive"));
    }
    let (version, hash) = wallet::decode_address(&req.address)
        .map_err(|e| ApiError::bad_request(&format!("bad address: {e}")))?;
    if version != state.network.p2pkh_prefix() {
        return Err(ApiError::bad_request("address is for another network"));
    }
    // Only track outputs this wallet can sign (else builds fail later, confusingly).
    let spk = wallet::p2pkh_script(&hash);
    let session = state
        .sessions
        .get(&session.id)
        .ok_or_else(|| ApiError::unauthorized("session expired; log in again"))?;
    if find_owned_index(&session.seed, state.network, &spk).is_none() {
        return Err(ApiError::bad_request(
            "address is not derived from the logged-in wallet (indices 0-63)",
        ));
    }
    let db = open_db(&state)?;
    db.upsert_utxo(&StoredUtxo {
        txid_hex: req.txid.to_lowercase(),
        vout: req.vout,
        address: req.address,
        spk,
        value_koinu: req.value_koinu,
        height: req.height,
    })
    .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    Ok(api_json(
        StatusCode::CREATED,
        &serde_json::json!({"ok": true}),
    ))
}

#[derive(Deserialize)]
pub struct UtxoRemoveReq {
    pub txid: String,
    pub vout: u32,
}

pub async fn utxo_remove(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<UtxoRemoveReq>,
) -> Result<Response, ApiError> {
    Authed::require(&state, &headers)?;
    let db = open_db(&state)?;
    db.delete_utxo(&req.txid, req.vout)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    Ok(api_json(StatusCode::OK, &serde_json::json!({"ok": true})))
}

// ---------------------------------------------------------------------------
// Address lookup + sync via Electrum (works whenever electrum_url is set,
// regardless of the broadcast `backend`)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct AddressQuery {
    pub address: String,
}

/// Read-only address lookup: balance + UTXOs from Electrum. Writes nothing —
/// foreign outputs must never enter the tracked (spendable) set implicitly.
pub async fn address_lookup(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(q): Query<AddressQuery>,
) -> Result<Response, ApiError> {
    AuthSession::require(&state, &headers)?;
    let cfg = state.config();
    let url = cfg.blockchain.electrum_url.clone().ok_or_else(|| {
        ApiError::bad_request(
            "address lookup needs electrum_url in settings \
             (e.g. ssl://dogecoin.stackwallet.com:50022)",
        )
    })?;
    let address = q.address.trim().to_string();
    if address.is_empty() {
        return Err(ApiError::bad_request("address must not be empty"));
    }
    let network = state.network;
    let out = tokio::task::spawn_blocking(move || {
        let provider = ElectrumProvider::new(network, &url)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let ((confirmed, unconfirmed), _, entries, height) = provider
            .client()
            .live_snapshot(&address)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let list: Vec<serde_json::Value> = entries
            .iter()
            .map(|u| {
                serde_json::json!({
                    "txid": u.tx_hash,
                    "vout": u.tx_pos,
                    "value_koinu": u.value_koinu,
                    "height": u.height,
                })
            })
            .collect();
        Ok::<_, ApiError>(serde_json::json!({
            "address": address,
            "network": format!("{network:?}").to_lowercase(),
            "confirmed_koinu": confirmed,
            "unconfirmed_koinu": unconfirmed,
            "utxo_count": list.len(),
            "utxos": list,
            "height": height,
            "source": "electrum",
            "note": "read-only lookup; POST /api/utxo/sync tracks an owned address for spending",
        }))
    })
    .await
    .map_err(|e| ApiError::internal(&format!("lookup task: {e}")))??;
    Ok(api_json(StatusCode::OK, &out))
}

#[derive(Deserialize)]
pub struct UtxoSyncReq {
    pub address: String,
}

/// Track an OWNED address: fetch its UTXOs from Electrum and replace the
/// locally tracked set for that address. Refuses foreign addresses (same rule
/// as `utxo/add`) so sends can only spend what this wallet signs.
pub async fn utxo_sync(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<UtxoSyncReq>,
) -> Result<Response, ApiError> {
    let session = Authed::require(&state, &headers)?.0;
    let cfg = state.config();
    let url = cfg
        .blockchain
        .electrum_url
        .clone()
        .ok_or_else(|| ApiError::bad_request("utxo sync needs electrum_url in settings"))?;
    let address = req.address.trim().to_string();
    // Validate + ownership check BEFORE any network I/O (fail fast).
    let (version, hash) = wallet::decode_address(&address)
        .map_err(|e| ApiError::bad_request(&format!("bad address: {e}")))?;
    if version != state.network.p2pkh_prefix() {
        return Err(ApiError::bad_request("address is for another network"));
    }
    let spk = wallet::p2pkh_script(&hash);
    let session = state
        .sessions
        .get(&session.id)
        .ok_or_else(|| ApiError::unauthorized("session expired; log in again"))?;
    if find_owned_index(&session.seed, state.network, &spk).is_none() {
        return Err(ApiError::bad_request(
            "address is not derived from the logged-in wallet (indices 0-63)",
        ));
    }
    let network = state.network;
    let db_path = state.db_path.clone();
    let out = tokio::task::spawn_blocking(move || {
        let provider = ElectrumProvider::new(network, &url)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let ((confirmed, unconfirmed), spk, entries, _) = provider
            .client()
            .live_snapshot(&address)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let db = Storage::open(&db_path).map_err(|e| ApiError::internal(&e.to_string()))?;
        // Replace stale entries for this address with the fresh set.
        let stale = db
            .list_utxos(Some(address.as_str()))
            .map_err(|e| ApiError::internal(&e.to_string()))?;
        for u in &stale {
            let _ = db.delete_utxo(&u.txid_hex, u.vout);
        }
        let mut total: i64 = 0;
        for u in &entries {
            total = total
                .checked_add(u.value_koinu)
                .ok_or_else(|| ApiError::internal("synced total overflows i64"))?;
            db.upsert_utxo(&StoredUtxo {
                txid_hex: u.tx_hash.clone(),
                vout: u.tx_pos,
                address: address.clone(),
                spk: spk.clone(),
                value_koinu: u.value_koinu,
                height: if u.height == 0 { None } else { Some(u.height) },
            })
            .map_err(|e| ApiError::internal(&e.to_string()))?;
        }
        Ok::<_, ApiError>(serde_json::json!({
            "address": address,
            "synced_utxos": entries.len(),
            "tracked_total_koinu": total,
            "confirmed_koinu": confirmed,
            "unconfirmed_koinu": unconfirmed,
            "source": "electrum",
        }))
    })
    .await
    .map_err(|e| ApiError::internal(&format!("sync task: {e}")))??;
    Ok(api_json(StatusCode::CREATED, &out))
}

#[derive(Deserialize, Default)]
pub struct UtxoSyncAllReq {
    pub from: Option<u32>,
    pub limit: Option<u32>,
}

/// Sync every owned receive address in `[from, from+limit)`: derive from the
/// logged-in seed, snapshot each via Electrum, and replace the tracked set.
/// Stops early after 5 consecutive empty addresses (standard gap limit).
/// Aborts the whole run on the first transport error — a dead server would
/// fail every address identically, so partial results would mislead.
pub async fn utxo_sync_all(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Json(req): Json<UtxoSyncAllReq>,
) -> Result<Response, ApiError> {
    let session = Authed::require(&state, &headers)?.0;
    let cfg = state.config();
    let url = cfg
        .blockchain
        .electrum_url
        .clone()
        .ok_or_else(|| ApiError::bad_request("utxo sync needs electrum_url in settings"))?;
    let session = state
        .sessions
        .get(&session.id)
        .ok_or_else(|| ApiError::unauthorized("session expired; log in again"))?;
    let from = req.from.unwrap_or(0);
    let limit = req.limit.unwrap_or(20).min(64);
    let network = state.network;
    let db_path = state.db_path.clone();
    let seed = session.seed.clone();
    let wallet_name = session.wallet.clone();
    let out = tokio::task::spawn_blocking(move || {
        let provider = ElectrumProvider::new(network, &url)
            .map_err(|e| ApiError::bad_request(&e.to_string()))?;
        let db = Storage::open(&db_path).map_err(|e| ApiError::internal(&e.to_string()))?;
        let mut per_address = Vec::new();
        let mut checked: u32 = 0;
        let mut synced_utxos: usize = 0;
        let mut total: i64 = 0;
        let mut gap: u32 = 0;
        let mut stopped_early = false;
        let mut height: Option<u32> = None;
        for index in from..from.saturating_add(limit) {
            let addr = Wallet::address_at(&seed, network, index)
                .map_err(|e| ApiError::internal(&e.to_string()))?;
            let ((confirmed, unconfirmed), spk, entries, h) = provider
                .client()
                .live_snapshot(&addr.address)
                .map_err(|e| ApiError::bad_request(&format!("electrum: {e}")))?;
            height = Some(h);
            checked += 1;
            if confirmed == 0 && unconfirmed == 0 && entries.is_empty() {
                gap += 1;
                if gap >= 5 {
                    stopped_early = true;
                    break;
                }
                continue;
            }
            gap = 0;
            let stale = db
                .list_utxos(Some(addr.address.as_str()))
                .map_err(|e| ApiError::internal(&e.to_string()))?;
            for u in &stale {
                let _ = db.delete_utxo(&u.txid_hex, u.vout);
            }
            for u in &entries {
                total = total
                    .checked_add(u.value_koinu)
                    .ok_or_else(|| ApiError::internal("synced total overflows i64"))?;
                db.upsert_utxo(&StoredUtxo {
                    txid_hex: u.tx_hash.clone(),
                    vout: u.tx_pos,
                    address: addr.address.clone(),
                    spk: spk.clone(),
                    value_koinu: u.value_koinu,
                    height: if u.height == 0 { None } else { Some(u.height) },
                })
                .map_err(|e| ApiError::internal(&e.to_string()))?;
            }
            let _ = db.record_address(
                &wallet_name,
                index,
                &addr.address,
                &addr.pubkey_compressed,
                &addr.script_pubkey,
            );
            synced_utxos += entries.len();
            per_address.push(serde_json::json!({
                "index": index,
                "address": addr.address,
                "confirmed_koinu": confirmed,
                "unconfirmed_koinu": unconfirmed,
                "utxos": entries.len(),
            }));
        }
        Ok::<_, ApiError>(serde_json::json!({
            "from": from,
            "checked": checked,
            "funded_addresses": per_address.len(),
            "synced_utxos": synced_utxos,
            "tracked_total_koinu": total,
            "stopped_early_gap_limit": stopped_early,
            "height": height,
            "addresses": per_address,
            "source": "electrum",
        }))
    })
    .await
    .map_err(|e| ApiError::internal(&format!("sync-all task: {e}")))??;
    Ok(api_json(StatusCode::CREATED, &out))
}

// ---------------------------------------------------------------------------
// Dashboard + QR
// ---------------------------------------------------------------------------

pub async fn dashboard(
    State(state): State<ApiState>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    AuthSession::require(&state, &headers)?;
    let cfg = state.config();
    let (height, height_note) = chain_height_best_effort(&cfg, state.network).await;
    let db = open_db(&state)?;
    let wallets = db
        .list_wallets()
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let balance = db
        .tracked_balance_koinu(None)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let utxo_count = db
        .list_utxos(None)
        .map_err(|e| ApiError::internal(&e.to_string()))?
        .len();
    let txs = db
        .list_txs(1000)
        .map_err(|e| ApiError::internal(&e.to_string()))?;
    let algos: Vec<serde_json::Value> = ALL_ALGORITHMS
        .iter()
        .map(|a| {
            let s = crate::crypto::scheme(*a);
            serde_json::json!({"name": a.name(), "available": s.is_available()})
        })
        .collect();
    Ok(api_json(
        StatusCode::OK,
        &serde_json::json!({
            "network": format!("{:?}", state.network).to_lowercase(),
            "backend": cfg.blockchain.backend,
            "height": height,
            "height_note": height_note,
            "wallets": wallets,
            "balance_koinu": balance,
            "utxo_count": utxo_count,
            "tx_count": txs.len(),
            "recent_txs": txs.iter().take(5).map(|t| serde_json::json!({
                "txid": t.txid_hex, "mode": t.mode, "confirmations": t.confirmations,
            })).collect::<Vec<_>>(),
            "algorithms": algos,
            "honesty": HONESTY,
        }),
    ))
}

async fn chain_height_best_effort(
    cfg: &crate::config::Config,
    network: crate::config::Network,
) -> (Option<u32>, String) {
    let cfg = cfg.clone();
    tokio::task::spawn_blocking(move || match cfg.blockchain.backend.as_str() {
        "mock" => (None, "mock backend is offline; no chain height".to_string()),
        "core-rpc" => match rpc_password() {
            None => (None, "core-rpc needs env DOGECOIN_RPC_PASSWORD".to_string()),
            Some(password) => match CoreRpcProvider::new(
                network,
                &cfg.blockchain.core_rpc_url,
                &cfg.blockchain.core_rpc_user,
            ) {
                Err(e) => (None, format!("core-rpc config: {e}")),
                Ok(provider) => match provider.live_height(&password) {
                    Ok(h) => (Some(h), "via Dogecoin Core RPC".to_string()),
                    Err(e) => (None, format!("core-rpc unreachable: {e}")),
                },
            },
        },
        "electrum" => match cfg.blockchain.electrum_url.clone() {
            None => (
                None,
                "electrum backend needs electrum_url in settings".to_string(),
            ),
            Some(url) => match ElectrumProvider::new(network, &url) {
                Err(e) => (None, format!("electrum config: {e}")),
                Ok(provider) => match provider.chain_height() {
                    Ok(h) => (Some(h), "via Electrum".to_string()),
                    Err(e) => (None, format!("electrum unreachable: {e}")),
                },
            },
        },
        "third-party" => match cfg.blockchain.third_party_url.clone() {
            None => (
                None,
                "third-party backend needs third_party_url in settings".to_string(),
            ),
            Some(base) => match ThirdPartyProvider::new(network, &base) {
                Err(e) => (None, format!("third-party config: {e}")),
                Ok(provider) => {
                    match crate::blockchain::http::get(
                        &provider.height_url(),
                        Duration::from_secs(10),
                    ) {
                        Err(e) => (None, format!("third-party unreachable: {e}")),
                        Ok((code, body)) => {
                            if code != 200 {
                                (None, format!("third-party http {code}"))
                            } else {
                                let v: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap_or_default();
                                let h = v
                                    .as_u64()
                                    .or_else(|| v.get("height").and_then(|x| x.as_u64()));
                                match h.and_then(|x| u32::try_from(x).ok()) {
                                    Some(height) => {
                                        (Some(height), "via third-party REST".to_string())
                                    }
                                    None => (
                                        None,
                                        "third-party height response unparseable".to_string(),
                                    ),
                                }
                            }
                        }
                    }
                }
            },
        },
        "p2p" => {
            let _ = P2pProvider::available();
            (
                None,
                "p2p scan needs a native libdogecoin build".to_string(),
            )
        }
        other => (None, format!("unknown backend '{other}'")),
    })
    .await
    .unwrap_or((None, "height lookup failed".to_string()))
}

#[derive(Deserialize)]
pub struct QrQuery {
    /// Generic payload (back-compat). Mutually exclusive with `address`.
    pub text: Option<String>,
    /// Dogecoin address for the validated wallet flow.
    pub address: Option<String>,
    /// Wallet flow only: "raw" (default) or "uri" (`dogecoin:` scheme).
    pub format: Option<String>,
    /// Wallet + URI flow only: DOGE decimal amount (`?amount=`).
    pub amount: Option<String>,
    /// Exact px per module. Absent = auto scale (>= 512 px across).
    pub scale: Option<u32>,
}

/// Resolves the QR payload: strict wallet validation for `address`, length
/// checks for generic `text`.
fn resolve_qr_payload(q: &QrQuery) -> Result<String, ApiError> {
    match (&q.text, &q.address) {
        (Some(_), Some(_)) => Err(ApiError::bad_request("pass text or address, not both")),
        (None, None) => Err(ApiError::bad_request("missing text or address")),
        (Some(text), None) => {
            let max = crate::api::qr::EcLevel::M.max_bytes();
            if text.is_empty() || text.len() > max {
                return Err(ApiError::bad_request(&format!(
                    "qr text must be 1-{max} bytes"
                )));
            }
            if text.bytes().any(|b| b.is_ascii_control()) {
                return Err(ApiError::bad_request(
                    "qr text must not contain control characters",
                ));
            }
            Ok(text.clone())
        }
        (None, Some(address)) => {
            let uri = match q.format.as_deref().unwrap_or("raw") {
                "raw" => false,
                "uri" => true,
                other => {
                    return Err(ApiError::bad_request(&format!(
                        "qr format must be raw or uri, got {other:?}"
                    )));
                }
            };
            crate::api::qr::payment_payload(address, uri, q.amount.as_deref())
                .map_err(|e| ApiError::bad_request(&e.to_string()))
        }
    }
}

fn qr_matrix_and_scale(
    payload: &str,
    scale: Option<u32>,
) -> Result<(crate::api::qr::QrMatrix, u32), ApiError> {
    let matrix = crate::api::qr::encode(payload.as_bytes())
        .map_err(|e| ApiError::bad_request(&e.to_string()))?;
    let scale = scale.unwrap_or_else(|| crate::api::qr::auto_scale(&matrix));
    Ok((matrix, scale))
}

/// Geometry headers so clients can size output in exact module multiples.
fn qr_geometry_headers(resp: &mut Response, matrix: &crate::api::qr::QrMatrix, scale: u32) {
    let headers = resp.headers_mut();
    headers.insert(
        "x-qr-modules",
        crate::api::qr::total_modules(matrix)
            .to_string()
            .parse()
            .expect("numeric header"),
    );
    headers.insert(
        "x-qr-version",
        matrix.version.to_string().parse().expect("numeric header"),
    );
    headers.insert(
        "x-qr-scale",
        scale.to_string().parse().expect("numeric header"),
    );
}

pub async fn qr_svg(Query(q): Query<QrQuery>) -> Result<Response, ApiError> {
    let payload = resolve_qr_payload(&q)?;
    let (matrix, scale) = qr_matrix_and_scale(&payload, q.scale)?;
    let svg = crate::api::qr::to_svg(&matrix, scale);
    let mut resp = Response::new(svg.into());
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        "image/svg+xml".parse().expect("static header"),
    );
    qr_geometry_headers(&mut resp, &matrix, scale);
    Ok(resp)
}

pub async fn qr_png(Query(q): Query<QrQuery>) -> Result<Response, ApiError> {
    let payload = resolve_qr_payload(&q)?;
    let (matrix, scale) = qr_matrix_and_scale(&payload, q.scale)?;
    let png = crate::api::qr::to_png(&matrix, scale).map_err(|e| ApiError::internal(&e))?;
    let mut resp = Response::new(png.into());
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        "image/png".parse().expect("static header"),
    );
    resp.headers_mut().insert(
        axum::http::header::CONTENT_DISPOSITION,
        "attachment; filename=\"dogecoin-qr.png\""
            .parse()
            .expect("static header"),
    );
    qr_geometry_headers(&mut resp, &matrix, scale);
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Response-secret audit helpers (used by tests below)
// ---------------------------------------------------------------------------

/// Scan a JSON response body for accidental secret leakage markers.
#[cfg(test)]
pub fn response_leaks_secret(body: &str) -> bool {
    let lower = body.to_lowercase();
    [
        "secret_key",
        "secretkey",
        "\"sk\"",
        "sealed_seed",
        "password",
        "wif",
        "mnemonic",
    ]
    .iter()
    .any(|m| lower.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::auth::pq_fingerprint;

    #[test]
    fn estimate_ranges_match_research_constants() {
        let state = ApiState::test_state();
        let falcon = estimate_for(TxMode::Falcon512Reveal, &state);
        assert_eq!((falcon.parts_min, falcon.parts_max), (1, 2)); // 752B max spills
        assert_eq!(falcon.tx_c_fee_floor_koinu, 100_000);
        assert!(falcon.tx_r_fee_min_koinu >= 200_000);
        let dil = estimate_for(TxMode::Dilithium2Reveal, &state);
        assert_eq!((dil.parts_min, dil.parts_max), (3, 3));
        let rcg = estimate_for(TxMode::RaccoonG44Reveal, &state);
        assert_eq!((rcg.parts_min, rcg.parts_max), (24, 24));
        assert!(!rcg.available); // no native lib in unit tests
        let std = estimate_for(TxMode::Standard, &state);
        assert_eq!((std.parts_min, std.parts_max), (0, 0));
        assert!(std.honesty.contains("not consensus-enforced"));
    }

    #[test]
    fn estimate_txr_len_scales_with_parts() {
        assert!(estimate_txr_len(1552, 1) > 1500);
        assert!(estimate_txr_len(36912, 24) > 38_000);
    }

    #[test]
    fn pq_public_view_has_no_secrets() {
        let pk = vec![7u8; 897];
        let key = crate::api::auth::StoredPqKey {
            id: "pq-1".to_string(),
            algorithm: Algorithm::Falcon512,
            fingerprint: pq_fingerprint(Algorithm::Falcon512, &pk),
            pk,
            sk: crate::crypto::SecretBytes::new(vec![0x5A; 1281]),
            created_at: 0,
        };
        let body = pq_key_public(&key).to_string();
        assert!(!response_leaks_secret(&body), "leak: {body}");
        assert!(body.contains(&key.fingerprint));
    }

    #[test]
    fn leak_scanner_catches_markers() {
        assert!(response_leaks_secret(r#"{"sealed_seed":"aa"}"#));
        assert!(response_leaks_secret(r#"{"password":"x"}"#));
        assert!(!response_leaks_secret(r#"{"pk_len":897,"sig_max":752}"#));
    }

    #[test]
    fn script_classifier_spots_commit_and_carrier() {
        let script = commitment::build_opreturn(Algorithm::Dilithium2, &[0xAB; 32]).unwrap();
        let kind = script_kind(&script, 0x71);
        assert_eq!(kind["kind"], "opreturn-commit");
        assert_eq!(kind["algorithm"], "dilithium2");
        let carrier = script_kind(&CARRIER_SPK, 0x71);
        assert_eq!(carrier["kind"], "p2sh-carrier");
        let p2pkh = wallet::p2pkh_script(&[0x11u8; 20]);
        let kind = script_kind(&p2pkh, 0x71);
        assert_eq!(kind["kind"], "p2pkh");
        assert!(
            kind["address"].as_str().unwrap().starts_with('m')
                || kind["address"].as_str().unwrap().starts_with('n')
        );
    }

    #[test]
    fn statuses_ladder_has_eight_with_current() {
        let ladder = all_statuses(VerificationStatus::FullyVerified);
        assert_eq!(ladder.len(), 8);
        assert_eq!(ladder.iter().filter(|s| s["current"] == true).count(), 1);
        assert_eq!(ladder[6]["name"], "fully-verified");
    }
}

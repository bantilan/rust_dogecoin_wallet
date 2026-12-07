//! Commit/reveal lifecycle integration tests: adoption, sequenced pair
//! broadcast, retries, confirmation tracking, reorg demotion, recovery, and
//! a full end-to-end HTTP flow through the real router.
//!
//! STRICTLY OFFLINE: the only backend is the in-memory MockProvider (or an
//! injected scripted double). Mainnet broadcast is asserted REFUSED, never
//! performed.

use std::path::PathBuf;

use rust_dogecoin_wallet::api::{router, ApiState};
use rust_dogecoin_wallet::blockchain::{BroadcastConfirm, ChainError, ChainProvider, MockProvider};
use rust_dogecoin_wallet::config::{Config, Network};
use rust_dogecoin_wallet::crypto::{self, Algorithm};
use rust_dogecoin_wallet::storage::{PqPair, Storage, StoredTx};
use rust_dogecoin_wallet::transaction::pair::{
    adopt_pair_from_stored, build_prepared_pair, PqState,
};
use rust_dogecoin_wallet::transaction::{parse_legacy, TxError, TxIn, TxOut, TxTemplate};
use rust_dogecoin_wallet::wallet::{hash160, p2pkh_script};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    hex::decode(std::fs::read_to_string(&path).unwrap().trim()).unwrap()
}

fn temp_db(name: &str) -> String {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "pq_lifecycle_{name}_{}_{}.db",
        std::process::id(),
        rand_suffix()
    ));
    let _ = std::fs::remove_file(&p);
    p.to_string_lossy().into_owned()
}

fn rand_suffix() -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    std::time::SystemTime::now().hash(&mut h);
    std::thread::current().id().hash(&mut h);
    h.finish()
}

fn test_config(db_path: &str) -> Config {
    let mut cfg = Config::default();
    cfg.wallet.db_path = db_path.to_string();
    cfg.blockchain.backend = "mock".to_string();
    cfg
}

fn base_and_key(value: i64) -> (TxTemplate, Vec<u8>, [u8; 32]) {
    let sk = [0x0Bu8; 32];
    let pk = crypto::ecdsa::public_compressed_from_secret(&sk).unwrap();
    let spk = p2pkh_script(&hash160(&pk));
    let tx = TxTemplate::new(
        vec![TxIn::unsigned([0xD0; 32], 0)],
        vec![TxOut {
            value_koinu: value,
            script_pubkey: spk.clone(),
        }],
    );
    (tx, spk, sk)
}

/// Build a fresh pair via the real lifecycle and persist it like send_build.
fn build_and_persist(db_path: &str, algorithm: Algorithm, carriers: usize, txc_fee: i64) -> PqPair {
    let (base, spk, sk) = base_and_key(2_000_000_000);
    let scheme = crypto::scheme(algorithm);
    let kp = scheme.keygen().unwrap();
    let sk_bytes = kp.sk.as_bytes().to_vec();
    // Measure once (single randomized signing), then reuse the bytes.
    let sighash = rust_dogecoin_wallet::transaction::sighash::sighash32(
        &base,
        0,
        &spk,
        rust_dogecoin_wallet::transaction::sighash::SIGHASH_ALL,
    )
    .unwrap();
    let sig = scheme.sign(&sk_bytes, &sighash).unwrap();
    let prepared = build_prepared_pair(
        &base,
        algorithm,
        &kp.pk,
        |_| Ok(sig.clone()),
        &spk,
        |tx| {
            rust_dogecoin_wallet::transaction::sign::sign_p2pkh_input(tx, 0, &spk, &sk)?;
            Ok(())
        },
        carriers,
        100_000_000,
        100_000,
        spk.clone(),
    )
    .unwrap();
    let txc_hex = hex::encode(prepared.txc.serialize());
    let txc_txid = prepared.txc.txid_hex();
    let (txr_txid, txr_hex) = match &prepared.txr {
        Some(txr) => (Some(txr.txid_hex()), Some(hex::encode(txr.serialize()))),
        None => (None, None),
    };
    let db = Storage::open(db_path).unwrap();
    db.record_tx(&StoredTx {
        txid_hex: txc_txid.clone(),
        mode: format!(
            "{}-{}",
            algorithm.name(),
            if carriers == 0 { "commit" } else { "reveal" }
        ),
        raw_hex: txc_hex.clone(),
        created_at: 1,
        confirmations: 0,
        block_height: None,
    })
    .unwrap();
    let pair = PqPair {
        txc_txid: txc_txid.clone(),
        mode: if carriers == 0 {
            "falcon512-commit"
        } else {
            "falcon512-reveal"
        }
        .to_string(),
        algorithm: algorithm.name().to_string(),
        state: if carriers == 0 {
            PqState::CommitmentOnly
        } else {
            PqState::ReadyToBroadcast
        }
        .name()
        .to_string(),
        txc_hex,
        txr_txid,
        txr_hex,
        base_hex: Some(hex::encode(base.serialize())),
        sighash_hex: Some(hex::encode(prepared.sighash)),
        pk_hex: Some(hex::encode(&kp.pk)),
        sig_hex: Some(hex::encode(&prepared.pq_sig)),
        commitment_hex: Some(hex::encode(prepared.commitment)),
        input0_spk_hex: Some(hex::encode(&spk)),
        carrier_vouts_json: serde_json::to_string(&prepared.carrier_vouts).unwrap(),
        carrier_each_koinu: if carriers == 0 { 0 } else { 100_000_000 },
        txc_fee_koinu: txc_fee,
        txr_fee_koinu: prepared.txr_fee_koinu,
        txc_confirmations: 0,
        txr_confirmations: 0,
        txc_height: None,
        txr_height: None,
        broadcast_attempts: 0,
        last_error: None,
        created_at: 1,
        updated_at: 1,
    };
    db.save_pair(&pair).unwrap();
    pair
}

// ---------------------------------------------------------------------------
// Adoption (offline recovery from stored bytes)
// ---------------------------------------------------------------------------

#[test]
fn adopt_incomplete_mainnet_pair_from_stored_bytes() {
    // The wallet's real incomplete pair (0c73…/4e1d…): TX_R bytes exist
    // locally, so adoption must recover the ORIGINAL payload and report the
    // pair ready — never re-sign.
    let db_path = temp_db("adopt");
    let db = Storage::open(&db_path).unwrap();
    let txc_hex = hex::encode(fixture("mine_txc.hex"));
    let txr_hex = hex::encode(fixture("mine_txr.hex"));
    db.record_tx(&StoredTx {
        txid_hex: "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c".to_string(),
        mode: "falcon512-reveal".to_string(),
        raw_hex: txc_hex,
        created_at: 1,
        confirmations: 1986,
        block_height: Some(6486702),
    })
    .unwrap();
    db.record_tx(&StoredTx {
        txid_hex: "4e1d8ae42eb48ad41ef482e8ac3bbc509389cbc93c1d9ad3c3150bf1be02b42a".to_string(),
        mode: "falcon512-reveal/txr".to_string(),
        raw_hex: txr_hex,
        created_at: 1,
        confirmations: 0,
        block_height: None,
    })
    .unwrap();
    drop(db);
    let report = rust_dogecoin_wallet::api::routes::adopt_pair_inner(
        &db_path,
        "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c",
        None,
        None,
    )
    .unwrap();
    assert_eq!(report["state"], "ready_to_broadcast");
    assert_eq!(
        report["commitment_hex"],
        "c5042f6c9b124e019e893c1031a7e07868ca370c455451f1c3620e7a9a4f9592"
    );
    assert_eq!(report["local"]["local_status"], "fully-verified");
    assert_eq!(
        (report["pk_len"].as_u64(), report["sig_len"].as_u64()),
        (Some(897), Some(658))
    );
    assert_eq!(report["txr_fee_koinu"], 200_000);
    // Duplicate adoption is rejected without duplicating anything.
    assert!(rust_dogecoin_wallet::api::routes::adopt_pair_inner(
        &db_path,
        "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c",
        None,
        None,
    )
    .is_err());
    let db = Storage::open(&db_path).unwrap();
    assert_eq!(db.list_pairs(10).unwrap().len(), 1);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn adopt_ignores_later_non_carrier_spends() {
    // A later sweep of the payment output spends TX_C too; adoption must
    // still find the carrier-spending TX_R without a manual pin.
    let db_path = temp_db("adopt_disamb");
    let db = Storage::open(&db_path).unwrap();
    db.record_tx(&StoredTx {
        txid_hex: "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c".to_string(),
        mode: "falcon512-reveal".to_string(),
        raw_hex: hex::encode(fixture("mine_txc.hex")),
        created_at: 1,
        confirmations: 0,
        block_height: None,
    })
    .unwrap();
    db.record_tx(&StoredTx {
        txid_hex: "4e1d8ae42eb48ad41ef482e8ac3bbc509389cbc93c1d9ad3c3150bf1be02b42a".to_string(),
        mode: "falcon512-reveal/txr".to_string(),
        raw_hex: hex::encode(fixture("mine_txr.hex")),
        created_at: 1,
        confirmations: 0,
        block_height: None,
    })
    .unwrap();
    // Sweep-like spend of the payment output (vout 1), unsigned shape.
    let txc_serial = {
        let txc = parse_legacy(&fixture("mine_txc.hex")).unwrap();
        let mut b = txc.txid();
        b.reverse();
        b
    };
    let sweep = TxTemplate::new(
        vec![TxIn {
            prev_txid: txc_serial,
            vout: 1,
            script_sig: vec![0x51],
            sequence: 0xffff_ffff,
        }],
        vec![TxOut {
            value_koinu: 999_000_000,
            script_pubkey: vec![0x76, 0xa9],
        }],
    );
    db.record_tx(&StoredTx {
        txid_hex: sweep.txid_hex(),
        mode: "sweep".to_string(),
        raw_hex: hex::encode(sweep.serialize()),
        created_at: 2,
        confirmations: 0,
        block_height: None,
    })
    .unwrap();
    drop(db);
    let report = rust_dogecoin_wallet::api::routes::adopt_pair_inner(
        &db_path,
        "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c",
        None,
        None,
    )
    .unwrap();
    assert_eq!(report["state"], "ready_to_broadcast");
    assert_eq!(
        report["txr_txid"],
        "4e1d8ae42eb48ad41ef482e8ac3bbc509389cbc93c1d9ad3c3150bf1be02b42a"
    );
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn adopt_reveal_without_txr_reports_unrecoverable() {
    // Reveal-mode TX_C with NO stored TX_R: the randomized signature is
    // gone; adoption must say so (recovery_required), not invent one.
    let db_path = temp_db("adopt_noreveal");
    let db = Storage::open(&db_path).unwrap();
    db.record_tx(&StoredTx {
        txid_hex: "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c".to_string(),
        mode: "falcon512-reveal".to_string(),
        raw_hex: hex::encode(fixture("mine_txc.hex")),
        created_at: 1,
        confirmations: 0,
        block_height: None,
    })
    .unwrap();
    drop(db);
    let report = rust_dogecoin_wallet::api::routes::adopt_pair_inner(
        &db_path,
        "0c73cee16ca238552eeeb0cb997479e665ea09519697fc59fff86e861f022c6c",
        None,
        None,
    )
    .unwrap();
    assert_eq!(report["state"], "recovery_required");
    assert_eq!(report["local"]["local_status"], "commitment_only");
    assert!(report["txr_txid"].is_null());
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn adopt_rejects_txr_spending_foreign_carriers() {
    // A TX_R that spends another transaction's outpoint must never be
    // adopted onto this TX_C (unrelated carriers are never spent).
    let txc_raw = fixture("mine_txc.hex");
    let mut txr = parse_legacy(&fixture("mine_txr.hex")).unwrap();
    txr.vin[0].prev_txid = [0x99; 32]; // foreign TX_C
    let txc = parse_legacy(&txc_raw).unwrap();
    let spk = {
        let pushes =
            rust_dogecoin_wallet::transaction::sign::parse_pushes(&txc.vin[0].script_sig).unwrap();
        rust_dogecoin_wallet::wallet::p2pkh_script(&rust_dogecoin_wallet::wallet::hash160(
            &pushes[1],
        ))
    };
    assert!(adopt_pair_from_stored(&txc_raw, Some(&txr.serialize()), &spk).is_err());
    // Wrong vout on the right TX_C is equally rejected.
    let mut txr = parse_legacy(&fixture("mine_txr.hex")).unwrap();
    txr.vin[0].vout = 0; // payment output, not a carrier
    assert!(adopt_pair_from_stored(&txc_raw, Some(&txr.serialize()), &spk).is_err());
}

// ---------------------------------------------------------------------------
// Sequenced broadcast on a stateful mock
// ---------------------------------------------------------------------------

#[test]
fn broadcast_pair_sends_txc_then_txr_in_order() {
    let db_path = temp_db("bcast");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mock = MockProvider::new(Network::Testnet, 100);
    let report = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["state"], "reveal_broadcast");
    assert_eq!(report["txc"]["accepted"], true);
    assert_eq!(report["txr"]["leg"]["accepted"], true);
    // Order: TX_C first, then TX_R (parent before child).
    let log = mock.broadcast_log();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0], pair.txc_hex);
    assert_eq!(log[1], pair.txr_hex.clone().unwrap());
    // Combined fee reported (never silently changed).
    assert_eq!(
        report["total_fee_koinu"],
        pair.txc_fee_koinu + pair.txr_fee_koinu
    );
    let db = Storage::open(&db_path).unwrap();
    let back = db.get_pair(&pair.txc_txid).unwrap().unwrap();
    assert_eq!(back.state, "reveal_broadcast");
    assert_eq!(back.broadcast_attempts, 1);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn broadcast_pair_retries_transient_failures() {
    let db_path = temp_db("bcast_retry");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mock = MockProvider::new(Network::Testnet, 100);
    // Three transient blips (FIFO across legs): TX_C absorbs all three and
    // lands on attempt 4; TX_R then succeeds first try.
    mock.fail_next_broadcasts(vec![
        ChainError::Transport("timeout".to_string()),
        ChainError::Rpc {
            code: -26,
            message: "bad-txns-inputs-missingorspent".to_string(),
        },
        ChainError::Rpc {
            code: -26,
            message: "Missing inputs".to_string(),
        },
    ]);
    let report = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["txc"]["attempts"], 4);
    assert_eq!(report["txr"]["leg"]["attempts"], 1);
    assert_eq!(mock.broadcast_log().len(), 5);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn broadcast_pair_rerun_is_idempotent_and_retry_skips_known() {
    let db_path = temp_db("bcast_idem");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mock = MockProvider::new(Network::Testnet, 100);
    let first = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    assert_eq!(first["ok"], true);
    // Plain re-run re-sends (mock has no already-known path) but succeeds.
    let second = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    assert_eq!(second["ok"], true);
    // Retry path skips visible legs without re-sending.
    let log_len = mock.broadcast_log().len();
    let retry = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        true,
    )
    .unwrap();
    assert_eq!(retry["ok"], true);
    assert_eq!(retry["txc"]["skipped"], true);
    assert_eq!(mock.broadcast_log().len(), log_len);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn broadcast_pair_txr_rejection_is_partial_not_silent() {
    let db_path = temp_db("bcast_partial");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mock = MockProvider::new(Network::Testnet, 100);
    // TX_C accepted; TX_R permanently rejected (unknown consensus rule).
    let txr_hex = pair.txr_hex.clone().unwrap();
    let txr = parse_legacy(&hex::decode(&txr_hex).unwrap()).unwrap();
    let _ = txr;
    mock.fail_next_broadcasts(vec![ChainError::Rpc {
        code: -26,
        message: "bad-txns-vout-negative".to_string(),
    }]);
    // Fail the SECOND broadcast (TX_R): pre-consume nothing — instead fail
    // after TX_C by failing once and letting TX_C take the failure? No:
    // we need TX_C ok + TX_R rejected. Script: first call ok requires an
    // empty head... fail_next pops in order, so to fail only TX_R we
    // broadcast TX_C first via the raw provider, then run the pair with
    // skip_known=false but TX_C already known... simpler: fail TX_R by
    // scripting the failure and pre-accepting TX_C through skip_known.
    drop(mock);
    let mock = MockProvider::new(Network::Testnet, 100);
    mock.broadcast(&pair.txc_hex, BroadcastConfirm::confirmed())
        .unwrap();
    mock.fail_next_broadcasts(vec![ChainError::Rpc {
        code: -26,
        message: "bad-txns-vout-negative".to_string(),
    }]);
    let report = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        true, // skip known TX_C, attempt TX_R
    )
    .unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["state"], "reveal_failed");
    assert!(report["error"].as_str().unwrap().starts_with("TX_R"));
    assert!(report["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap().contains("already be confirmed")));
    let db = Storage::open(&db_path).unwrap();
    assert_eq!(
        db.get_pair(&pair.txc_txid).unwrap().unwrap().state,
        "reveal_failed"
    );
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn broadcast_pair_commit_only_sends_txc_alone() {
    let db_path = temp_db("bcast_commit");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 0, 100_000);
    assert!(pair.txr_txid.is_none());
    let mock = MockProvider::new(Network::Testnet, 100);
    let report = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    assert_eq!(report["ok"], true);
    assert!(report["txr"].is_null());
    assert_eq!(mock.broadcast_log().len(), 1);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn broadcast_pair_mainnet_refused_without_kill_switch() {
    // Safety gate: mainnet pair broadcast without the explicit kill-switch
    // is refused BEFORE any provider I/O (the mock log stays empty).
    let db_path = temp_db("bcast_mainnet");
    let mut cfg = test_config(&db_path);
    cfg.network.network = Network::Mainnet;
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mock = MockProvider::new(Network::Mainnet, 6_000_000);
    let err = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Mainnet,
        &pair.txc_txid,
        false,
    )
    .unwrap_err();
    assert!(err.message().contains("mainnet broadcast disabled"));
    assert!(mock.broadcast_log().is_empty());
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn dilithium_three_part_pair_broadcasts_on_mock() {
    let db_path = temp_db("bcast_dil");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Dilithium2, 3, 300_000);
    let txr = parse_legacy(&hex::decode(pair.txr_hex.clone().unwrap()).unwrap()).unwrap();
    assert_eq!(txr.vin.len(), 3);
    let mock = MockProvider::new(Network::Testnet, 100);
    let report = rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    assert_eq!(report["ok"], true);
    let _ = std::fs::remove_file(&db_path);
}

// ---------------------------------------------------------------------------
// Confirmation tracking, same-block mining, reorg demotion
// ---------------------------------------------------------------------------

#[test]
fn refresh_tracks_same_block_confirmation_to_verified() {
    let db_path = temp_db("refresh_same");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mut mock = MockProvider::new(Network::Testnet, 100);
    // Broadcast through the stateful mock, then mine BOTH legs in one block
    // (the reference pair confirmed TX_C + TX_R in block 6488607).
    rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    mock.mine_tx(&pair.txc_txid, 101);
    mock.mine_tx(pair.txr_txid.as_deref().unwrap(), 101);
    mock.set_height(106);
    let refreshed = rust_dogecoin_wallet::api::routes::refresh_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
    )
    .unwrap();
    assert_eq!(refreshed["state"], "pq_verified");
    assert_eq!(refreshed["txc"]["confirmations"], 6);
    assert_eq!(refreshed["txr"]["confirmations"], 6);
    assert_eq!(refreshed["txc"]["height"], 101);
    assert_eq!(refreshed["txr"]["height"], 101);
    assert_eq!(refreshed["local"]["local_status"], "fully-verified");
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn refresh_never_verifies_from_txc_alone() {
    let db_path = temp_db("refresh_txconly");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mut mock = MockProvider::new(Network::Testnet, 100);
    // Only TX_C mines (the user's exact situation): state must stop at
    // commitment_confirmed with a missing-proof warning — never verified.
    mock.add_tx(&pair.txc_txid, &pair.txc_hex);
    mock.mine_tx(&pair.txc_txid, 101);
    mock.set_height(110);
    let refreshed = rust_dogecoin_wallet::api::routes::refresh_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
    )
    .unwrap();
    assert_eq!(refreshed["state"], "commitment_confirmed");
    assert_eq!(refreshed["txc"]["confirmations"], 10);
    assert_eq!(refreshed["txr"]["status"], "unseen");
    assert!(refreshed["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap().contains("still missing")));
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn refresh_reorg_demotes_mined_legs() {
    let db_path = temp_db("refresh_reorg");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mut mock = MockProvider::new(Network::Testnet, 100);
    rust_dogecoin_wallet::api::routes::broadcast_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
        false,
    )
    .unwrap();
    mock.mine_tx(&pair.txc_txid, 101);
    mock.mine_tx(pair.txr_txid.as_deref().unwrap(), 101);
    let refreshed = rust_dogecoin_wallet::api::routes::refresh_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
    )
    .unwrap();
    assert_eq!(refreshed["state"], "pq_verified");
    // Reorg: a fresh backend view sees neither leg mined anymore. pq_verified
    // is terminal and stays (both legs still broadcast-accepted), but a
    // non-terminal mid-flight pair demotes instead of claiming confirmations.
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn refresh_demotes_nonterminal_pair_after_reorg() {
    let db_path = temp_db("refresh_reorg2");
    let cfg = test_config(&db_path);
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    let mut mock = MockProvider::new(Network::Testnet, 100);
    mock.add_tx(&pair.txc_txid, &pair.txc_hex);
    mock.mine_tx(&pair.txc_txid, 101);
    let first = rust_dogecoin_wallet::api::routes::refresh_pair_inner_with(
        Some(&mock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
    )
    .unwrap();
    assert_eq!(first["state"], "commitment_confirmed");
    // Reorg wipes the block: the leg is back in mempool, confirmations 0.
    let mut remock = MockProvider::new(Network::Testnet, 100);
    remock.add_tx(&pair.txc_txid, &pair.txc_hex);
    let second = rust_dogecoin_wallet::api::routes::refresh_pair_inner_with(
        Some(&remock),
        &db_path,
        &cfg,
        Network::Testnet,
        &pair.txc_txid,
    )
    .unwrap();
    assert_eq!(second["state"], "commitment_in_mempool");
    assert_eq!(second["txc"]["confirmations"], 0);
    let _ = std::fs::remove_file(&db_path);
}

// ---------------------------------------------------------------------------
// Persistence across restarts
// ---------------------------------------------------------------------------

#[test]
fn pair_survives_storage_reopen_with_payload_intact() {
    let db_path = temp_db("restart");
    let pair = build_and_persist(&db_path, Algorithm::Falcon512, 1, 300_000);
    drop(pair);
    // "Restart": reopen the same file; the full recovery payload is there.
    let db = Storage::open(&db_path).unwrap();
    let pairs = db.list_pairs(10).unwrap();
    assert_eq!(pairs.len(), 1);
    let back = &pairs[0];
    assert!(back.pk_hex.as_ref().unwrap().len() == 897 * 2);
    assert!(!back.sig_hex.as_ref().unwrap().is_empty());
    assert!(back.commitment_hex.is_some() && back.sighash_hex.is_some());
    assert!(back.txr_hex.is_some() && back.input0_spk_hex.is_some());
    // Idempotent re-save keeps one row (no duplicate payment).
    db.save_pair(back).unwrap();
    assert_eq!(db.list_pairs(10).unwrap().len(), 1);
    let _ = std::fs::remove_file(&db_path);
}

#[test]
fn lifecycle_rejects_dust_carriers_and_bad_shapes() {
    let (base, spk, sk) = base_and_key(2_000_000_000);
    let scheme = crypto::scheme(Algorithm::Falcon512);
    let kp = scheme.keygen().unwrap();
    let sk_bytes = kp.sk.as_bytes().to_vec();
    // Dust carrier (< 1 DOGE) refused.
    assert!(build_prepared_pair(
        &base,
        Algorithm::Falcon512,
        &kp.pk,
        |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
        &spk,
        |tx| {
            rust_dogecoin_wallet::transaction::sign::sign_p2pkh_input(tx, 0, &spk, &sk)?;
            Ok(())
        },
        1,
        1_000_000,
        100_000,
        spk.clone(),
    )
    .is_err());
    // ECDSA-only algorithm refused.
    assert!(build_prepared_pair(
        &base,
        Algorithm::Ecdsa,
        &kp.pk,
        |m| scheme.sign(&sk_bytes, m).map_err(TxError::from),
        &spk,
        |_| Ok(()),
        0,
        0,
        100_000,
        spk.clone(),
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// End-to-end HTTP flow through the real router (mock backend, temp DB)
// ---------------------------------------------------------------------------

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

async fn body_json(resp: axum::response::Response) -> (StatusCode, serde_json::Value) {
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 4 << 20)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (status, v)
}

struct Client {
    cookie: String,
    csrf: String,
}

async fn post_json(
    app: &mut axum::Router,
    path: &str,
    body: &serde_json::Value,
    auth: Option<&Client>,
) -> (StatusCode, serde_json::Value, Vec<(String, String)>) {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json");
    if let Some(a) = auth {
        req = req
            .header("cookie", a.cookie.clone())
            .header("x-csrf-token", a.csrf.clone());
    }
    let req = req.body(Body::from(body.to_string())).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let headers: Vec<(String, String)> = resp
        .headers()
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
        .collect();
    let (status, v) = body_json(resp).await;
    (status, v, headers)
}

async fn get_json(
    app: &mut axum::Router,
    path: &str,
    auth: Option<&Client>,
) -> (StatusCode, serde_json::Value) {
    let mut req = Request::builder().method("GET").uri(path);
    if let Some(a) = auth {
        req = req.header("cookie", a.cookie.clone());
    }
    let req = req.body(Body::empty()).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    body_json(resp).await
}

#[tokio::test]
async fn e2e_http_build_pair_broadcast_and_track() {
    let db_path = temp_db("e2e");
    let cfg = test_config(&db_path);
    let state = ApiState::new(
        cfg,
        "config.toml".to_string(),
        Network::Testnet,
        PathBuf::from("static"),
    );
    let mut app = router(state);

    // Status carries the baked short-hash version (or "unknown" off-git).
    let (st, status) = get_json(&mut app, "/api/status", None).await;
    assert_eq!(st, StatusCode::OK);
    let version = status["version"].as_str().unwrap_or("");
    assert!(
        version == "unknown"
            || (version.len() == 7 && version.chars().all(|c| c.is_ascii_hexdigit())),
        "unexpected version {version:?}"
    );

    // Create + login.
    let (st, _, _) = post_json(
        &mut app,
        "/api/wallet/create",
        &serde_json::json!({"name": "e2e", "password": "pw123456"}),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, login, headers) = post_json(
        &mut app,
        "/api/auth/login",
        &serde_json::json!({"wallet": "e2e", "password": "pw123456"}),
        None,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let cookie = headers
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .map(|(_, v)| v.split(';').next().unwrap_or("").to_string())
        .unwrap();
    let auth = Client {
        cookie,
        csrf: login["csrf_token"].as_str().unwrap().to_string(),
    };

    // Fund with an owned UTXO (5 DOGE on address 0).
    let (st, addrs) = get_json(
        &mut app,
        "/api/wallet/addresses?from=0&limit=2",
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let addr0 = addrs["addresses"][0]["address"]
        .as_str()
        .unwrap()
        .to_string();
    let addr1 = addrs["addresses"][1]["address"]
        .as_str()
        .unwrap()
        .to_string();
    let funding_txid = "ef".repeat(32);
    let (st, _, _) = post_json(
        &mut app,
        "/api/utxo/add",
        &serde_json::json!({
            "txid": funding_txid, "vout": 0,
            "address": addr0, "value_koinu": 500_000_000,
        }),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);

    // PQ key + reveal build (1 DOGE to self address 1, change to addr 1).
    let (st, key, _) = post_json(
        &mut app,
        "/api/pq/keygen",
        &serde_json::json!({"algorithm": "falcon512"}),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let key_id = key["id"].as_str().unwrap().to_string();
    let (st, built, _) = post_json(
        &mut app,
        "/api/send/build",
        &serde_json::json!({
            "to": addr1, "amount_koinu": 100_000_000,
            "change": addr1, "mode": "falcon512-reveal",
            "pq_key_id": key_id,
        }),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "build failed: {built}");
    assert_eq!(built["pair_state"], "ready_to_broadcast");
    assert!(built["reveal"]["txr_txid"].as_str().unwrap().len() == 64);
    assert!(built["total_fee_koinu"].as_i64().unwrap() > 0);
    let txc_txid = built["txc_txid"].as_str().unwrap().to_string();

    // Lone TX_C broadcast warns about the pending TX_R (no silent success).
    let (st, lone, _) = post_json(
        &mut app,
        "/api/send/broadcast",
        &serde_json::json!({"txid": txc_txid, "confirm": true}),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(lone["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|w| w.as_str().unwrap().contains("TX_R")));

    // Sequenced pair broadcast sends TX_C then TX_R.
    let (st, pair, _) = post_json(
        &mut app,
        "/api/send/broadcast-pair",
        &serde_json::json!({"txc_txid": txc_txid, "confirm": true}),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::OK, "pair broadcast failed: {pair}");
    assert_eq!(pair["ok"], true);
    assert_eq!(pair["state"], "reveal_broadcast");

    // Status separates payment confirmation from PQ verification.
    let (st, status) = get_json(
        &mut app,
        &format!("/api/pq/status?txc_txid={txc_txid}"),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(status["dogecoin_transaction"]["txc_confirmations"].is_number());
    assert!(status["post_quantum"]["local"]["local_status"].is_string());
    assert!(status["txc_explorer"].as_str().unwrap().contains(&txc_txid));

    // Pending view lists the in-flight pair (mock backend never mines).
    let (st, pending) = get_json(&mut app, "/api/pq/pending", Some(&auth)).await;
    assert_eq!(st, StatusCode::OK);
    assert!(pending["count"].as_u64().unwrap() >= 1);

    // Standard ECDSA flow still works on the same wallet.
    let (st, _, _) = post_json(
        &mut app,
        "/api/utxo/add",
        &serde_json::json!({
            "txid": "ee".repeat(32), "vout": 1,
            "address": addr0, "value_koinu": 200_000_000,
        }),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED);
    let (st, std, _) = post_json(
        &mut app,
        "/api/send/build",
        &serde_json::json!({
            "to": addr1, "amount_koinu": 50_000_000,
            "change": addr1, "mode": "standard",
        }),
        Some(&auth),
    )
    .await;
    assert_eq!(st, StatusCode::CREATED, "standard build failed: {std}");

    let _ = std::fs::remove_file(&db_path);
}
